package statewire

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"runtime"
	"testing"

	"github.com/openvandra/keywire/go/internal/statepb"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const testMaxName = 64

// counting reads from r, counting the bytes it hands out.
type counting struct {
	r io.Reader
	n int
}

func (c *counting) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// headOf reads b, a message with its length, through ReadHead and Rest.
func headOf(b []byte, bound int) (*Head, *statepb.Envelope, error) {
	r := NewReader(bytes.NewReader(b), bound, NewDecoder(testCounts))
	h, err := r.ReadHead(testMaxName, VersionRequired)
	if err != nil {
		return nil, nil, err
	}
	if h.Version != Version {
		return h, nil, nil
	}
	env, err := h.Rest()
	return h, env, err
}

// Every vector of a first message reads through the head as Read reads
// it: what Read takes, the head takes, equal; what Read refuses, the head
// refuses, or finds of no version, which the responder refuses.
func TestHeadReadsTheVectorsAsReadDoes(t *testing.T) {
	v := generate()
	for _, c := range v.Valid {
		b, _ := hex.DecodeString(c.Hex)
		want, _, err := NewReader(bytes.NewReader(b), v.Bound, NewDecoder(testCounts)).Read()
		if err != nil {
			t.Fatal(err)
		}
		h, got, err := headOf(b, v.Bound)
		switch {
		case want.Version == 0:
			if err != nil || h.Version != 0 {
				t.Errorf("%s: a later message read as %v, %v", c.Why, h, err)
			}
		case err != nil || !proto.Equal(got, want):
			t.Errorf("%s: %v", c.Why, err)
		}
	}
	for _, c := range v.Refused {
		b, _ := hex.DecodeString(c.Hex)
		if h, _, err := headOf(b, v.Bound); err == nil && h.Version == Version {
			t.Errorf("%s: taken", c.Why)
		}
	}
}

func request(body *statepb.Envelope) []byte {
	body.Version = Version
	return Encode(body)
}

// The head of a command, query or channel open holds its name, id and the
// payload's declared length, and is read without any of the payload; an
// absent payload declares 0.
func TestHeadStopsBeforeThePayload(t *testing.T) {
	id := bytes.Repeat([]byte{7}, 16)
	payload := bytes.Repeat([]byte{1}, 1000)
	for _, c := range []struct {
		why  string
		env  *statepb.Envelope
		body int
		name string
		id   []byte
		size int
	}{
		{"a command", &statepb.Envelope{Body: &statepb.Envelope_Command{Command: &statepb.Command{Id: id, Name: "put", Payload: payload}}}, BodyCommand, "put", id, 1000},
		{"a command of no payload", &statepb.Envelope{Body: &statepb.Envelope_Command{Command: &statepb.Command{Id: id, Name: "put"}}}, BodyCommand, "put", id, 0},
		{"a command of no name", &statepb.Envelope{Body: &statepb.Envelope_Command{Command: &statepb.Command{Id: id, Payload: payload}}}, BodyCommand, "", id, 1000},
		{"a query", &statepb.Envelope{Body: &statepb.Envelope_Query{Query: &statepb.Query{Name: "sum", Args: payload}}}, BodyQuery, "sum", nil, 1000},
		{"a query of no args", &statepb.Envelope{Body: &statepb.Envelope_Query{Query: &statepb.Query{Name: "sum"}}}, BodyQuery, "sum", nil, 0},
		{"an empty query", &statepb.Envelope{Body: &statepb.Envelope_Query{Query: &statepb.Query{}}}, BodyQuery, "", nil, 0},
		{"a channel open", &statepb.Envelope{Body: &statepb.Envelope_OpenChannel{OpenChannel: &statepb.OpenChannel{Name: "chat", Payload: payload}}}, BodyOpenChannel, "chat", nil, 1000},
		{"a channel open of no payload", &statepb.Envelope{Body: &statepb.Envelope_OpenChannel{OpenChannel: &statepb.OpenChannel{Name: "chat"}}}, BodyOpenChannel, "chat", nil, 0},
	} {
		b := request(c.env)
		cr := &counting{r: bytes.NewReader(b)}
		r := NewReader(cr, testBound, NewDecoder(testCounts))
		h, err := r.ReadHead(testMaxName, VersionRequired)
		if err != nil {
			t.Fatalf("%s: %v", c.why, err)
		}
		if !h.Deferred() || h.Body != c.body || h.Name != c.name || !bytes.Equal(h.ID, c.id) || h.Payload != c.size {
			t.Fatalf("%s: head %+v", c.why, h)
		}
		if cr.n != len(b)-c.size {
			t.Fatalf("%s: %d bytes read of %d before the payload of %d", c.why, cr.n, len(b), c.size)
		}
		env, err := h.Rest()
		if err != nil || !proto.Equal(env, c.env) || cr.n != len(b) {
			t.Fatalf("%s: rest %v, %d bytes read", c.why, err, cr.n)
		}
	}
}

// A request declaring a payload of most of the frame bound is read up to
// it only: no byte of the payload is read, and nothing of its size is
// allocated.
func TestHeadAllocatesNothingForThePayload(t *testing.T) {
	const declared = 4 << 20
	frame := func(env *statepb.Envelope) []byte {
		// The message as it travels, its payload declared and absent.
		b := request(env)
		return b[:len(b)-1]
	}
	one := []byte{1}
	for _, env := range []*statepb.Envelope{
		{Body: &statepb.Envelope_Command{Command: &statepb.Command{Id: bytes.Repeat([]byte{7}, 16), Name: "put", Payload: one}}},
		{Body: &statepb.Envelope_Query{Query: &statepb.Query{Name: "sum", Args: one}}},
		{Body: &statepb.Envelope_OpenChannel{OpenChannel: &statepb.OpenChannel{Name: "chat", Payload: one}}},
	} {
		head := frame(env)
		// Rewrite the lengths for a payload of declared bytes.
		b := rewrite(t, head, declared)
		cr := &counting{r: io.MultiReader(bytes.NewReader(b), bytes.NewReader(make([]byte, declared)))}
		r := NewReader(cr, 8<<20, NewDecoder(testCounts))
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		h, err := r.ReadHead(testMaxName, VersionRequired)
		runtime.ReadMemStats(&after)
		if err != nil {
			t.Fatal(err)
		}
		if h.Payload != declared || cr.n != len(b) {
			t.Fatalf("declared %d, %d bytes read of a head of %d", h.Payload, cr.n, len(b))
		}
		if grew := after.TotalAlloc - before.TotalAlloc; grew > 64<<10 {
			t.Fatalf("%d bytes allocated reading the head of a %d-byte payload", grew, declared)
		}
	}
}

// rewrite re-frames a request whose payload is its last byte for a
// payload of size bytes, giving its head with the length prefix.
func rewrite(t *testing.T, b []byte, size int) []byte {
	t.Helper()
	m := b[4:]
	// version (2 bytes), body tag (1), body length, body fields, payload tag, its length (1).
	if m[0] != 0x08 {
		t.Fatal("no version")
	}
	bodyTag := m[2]
	bodyLen, n := protowire.ConsumeVarint(m[3:])
	inner := m[3+n:]
	if int(bodyLen) != len(inner)+1 {
		t.Fatalf("body %d of %d", bodyLen, len(inner)+1)
	}
	// inner ends with the payload's tag and its length 1.
	fields, ptag := inner[:len(inner)-2], inner[len(inner)-2]
	body := append(append(append([]byte{}, fields...), ptag), protowire.AppendVarint(nil, uint64(size))...)
	msg := append([]byte{0x08, byte(Version), bodyTag}, protowire.AppendVarint(nil, uint64(len(body)+size))...)
	msg = append(msg, body...)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(msg)+size)), msg...)
}

// A head is refused while it is read, before its payload, unless every
// field before the payload is in its one form and order and the payload
// ends where the message does.
func TestHeadRefusesWhatDecodeRefuses(t *testing.T) {
	id := bytes.Repeat([]byte{7}, 16)
	tag := func(num protowire.Number) []byte { return protowire.AppendTag(nil, num, protowire.BytesType) }
	lenField := func(num protowire.Number, b []byte) []byte { return protowire.AppendBytes(tag(num), b) }
	msg := func(body protowire.Number, fields ...[]byte) []byte {
		b := bytes.Join(fields, nil)
		return append([]byte{0x08, Version}, lenField(body, b)...)
	}
	frame := func(m []byte) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(m))), m...) }
	for why, m := range map[string][]byte{
		"a name past maxName":          msg(BodyQuery, lenField(1, bytes.Repeat([]byte{'a'}, testMaxName+1)), lenField(2, []byte{1})),
		"a name not UTF-8":             msg(BodyQuery, lenField(1, []byte{0xff}), lenField(2, []byte{1})),
		"an empty name written":        msg(BodyQuery, lenField(1, nil), lenField(2, []byte{1})),
		"an empty payload written":     msg(BodyQuery, lenField(1, []byte("q")), lenField(2, nil)),
		"a command id of 15 bytes":     msg(BodyCommand, lenField(1, id[:15]), lenField(2, []byte("c"))),
		"fields out of order":          msg(BodyCommand, lenField(2, []byte("c")), lenField(1, id)),
		"a field twice":                msg(BodyQuery, lenField(1, []byte("q")), lenField(1, []byte("q"))),
		"a name as a varint":           msg(BodyQuery, protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 1)),
		"a field after the body":       append(msg(BodyQuery, lenField(1, []byte("q"))), lenField(40, []byte{1})...),
		"a second body":                append(msg(BodyQuery, lenField(1, []byte("q"))), lenField(BodyOpenChannel, lenField(1, []byte("c")))...),
		"a second body as a payload":   append(msg(BodyQuery, lenField(1, []byte("q"))), lenField(2, []byte{1})...),
		"a version twice":              append([]byte{0x08, Version}, msg(BodyQuery, lenField(1, []byte("q")))...),
		"a version not shortest":       append([]byte{0x08, 0x81, 0x00}, msg(BodyQuery, lenField(1, []byte("q")))[2:]...),
		"a version past 2^32-1":        append(protowire.AppendVarint([]byte{0x08}, 1<<32), msg(BodyQuery, lenField(1, []byte("q")))[2:]...),
		"a version only":               {0x08, Version},
		"a body length past the frame": append([]byte{0x08, Version}, append(tag(BodyQuery), 9, 0x0a, 1, 'q')...),
		"nothing":                      {},
	} {
		// Refused by the head itself, before anything of a payload is read.
		r := NewReader(bytes.NewReader(frame(m)), testBound, NewDecoder(testCounts))
		if _, err := r.ReadHead(testMaxName, VersionRequired); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", why, err)
		}
	}
	// A payload declared past the message's end is refused once its length
	// is read.
	body := []byte{0x0a, 1, 'q', 0x12, 2, 1}
	b := frame(append([]byte{0x08, Version, 0x3a, byte(len(body))}, body...))
	if _, _, err := headOf(b, testBound); !errors.Is(err, ErrMalformed) {
		t.Errorf("a payload past the message: %v", err)
	}
	// Another version is told at once, the rest unread.
	cr := &counting{r: bytes.NewReader(frame(append([]byte{0x08, 2}, lenField(BodyQuery, lenField(1, []byte("q")))...)))}
	h, err := NewReader(cr, testBound, NewDecoder(testCounts)).ReadHead(testMaxName, VersionRequired)
	if err != nil || h.Version != 2 || cr.n != 6 {
		t.Errorf("another version: %+v %v, %d bytes read", h, err, cr.n)
	}
}

// A length past the bound is refused before any of the message is read,
// and a message cut short fails as a cut stream.
func TestHeadBoundsAndCuts(t *testing.T) {
	b := binary.BigEndian.AppendUint32(nil, uint32(testBound+1))
	if _, err := NewReader(bytes.NewReader(b), testBound, NewDecoder(testCounts)).ReadHead(testMaxName, VersionRequired); !errors.Is(err, ErrFrame) {
		t.Fatalf("past the bound: %v", err)
	}
	whole := request(&statepb.Envelope{Body: &statepb.Envelope_Query{Query: &statepb.Query{Name: "sum", Args: []byte("abc")}}})
	for cut := 1; cut < len(whole); cut++ {
		r := NewReader(bytes.NewReader(whole[:cut]), testBound, NewDecoder(testCounts))
		h, err := r.ReadHead(testMaxName, VersionRequired)
		if err == nil {
			_, err = h.Rest()
		}
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("cut at %d: %v", cut, err)
		}
	}
}

// What the head and Rest take, Decode takes alike; what Decode takes as a
// first message, the head takes, unless a name is past maxName or a
// command's id is not 16 bytes, or a trace exceeds its frame/string bounds.
func FuzzReadHead(f *testing.F) {
	v := generate()
	for _, c := range append(v.Valid, v.Refused...) {
		b, _ := hex.DecodeString(c.Hex)
		f.Add(b[4:])
	}
	// Trailers at and past their bound, after a payload and without one.
	for _, n := range []int{MaxTrailer, MaxTrailer + 1} {
		tr := protowire.AppendBytes(protowire.AppendTag(nil, 3, protowire.BytesType), make([]byte, n-3))
		for _, fields := range [][]byte{{0x0a, 1, 'q', 0x12, 1, 1}, {0x0a, 1, 'q'}} {
			body := append(append([]byte{}, fields...), tr...)
			f.Add(protowire.AppendBytes(protowire.AppendTag([]byte{0x08, Version}, BodyQuery, protowire.BytesType), body))
		}
	}
	dec := NewDecoder(testCounts)
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > testBound {
			return
		}
		framed := append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
		h, got, err := headOf(framed, testBound)
		want, derr := dec.Decode(b)
		if err == nil && h.Version == Version {
			if derr != nil || !proto.Equal(got, want) {
				t.Fatalf("the head took %x, Decode: %v", b, derr)
			}
			return
		}
		if derr != nil || want.Version != Version {
			return
		}
		if tr := want.GetTrace(); tr != nil && (len(b) > MaxTraceEnvelope || len(tr.Parent) > 55 || len(tr.State) > 512) {
			return
		}
		name, id := "", []byte(nil)
		var inner proto.Message
		switch m := want.Body.(type) {
		case *statepb.Envelope_Command:
			name, id, inner = m.Command.GetName(), m.Command.GetId(), m.Command
			if len(id) != 16 {
				return
			}
		case *statepb.Envelope_Query:
			name, inner = m.Query.GetName(), m.Query
		case *statepb.Envelope_OpenChannel:
			name, inner = m.OpenChannel.GetName(), m.OpenChannel
		}
		if inner != nil && trailerOfBody(b) > MaxTrailer {
			// Decode takes any trailer; the head bounds it.
			return
		}
		if len(name) <= testMaxName {
			t.Fatalf("Decode took %x, the head: %v", b, err)
		}
	})
}

// A request's trailer, the fields of its body it does not declare after
// its payload, is bounded by its length before any of the payload is read,
// and skipped with it.
func TestHeadBoundsTheTrailer(t *testing.T) {
	id := bytes.Repeat([]byte{7}, 16)
	lenField := func(num protowire.Number, b []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(nil, num, protowire.BytesType), b)
	}
	frame := func(body protowire.Number, fields ...[]byte) []byte {
		m := append([]byte{0x08, Version}, lenField(body, bytes.Join(fields, nil))...)
		return append(binary.BigEndian.AppendUint32(nil, uint32(len(m))), m...)
	}
	payload := bytes.Repeat([]byte{2}, 512)
	// What a trailer of n bytes is: one undeclared field of that length.
	trailer := func(n int) []byte {
		for l := n - 2; l >= 0; l-- {
			if f := lenField(4, make([]byte, l)); len(f) == n {
				return f
			}
		}
		panic(n)
	}
	for _, c := range []struct {
		why     string
		b       []byte
		payload int
		trailer int
	}{
		{"a trailer after the payload", frame(BodyCommand, lenField(1, id), lenField(2, []byte("c")), lenField(3, payload), trailer(MaxTrailer)), 512, MaxTrailer},
		{"a trailer after an absent payload", frame(BodyQuery, lenField(1, []byte("q")), trailer(10)), 0, 10},
		{"a trailer of a channel open", frame(BodyOpenChannel, lenField(1, []byte("c")), lenField(2, payload), protowire.AppendVarint(protowire.AppendTag(nil, 9, protowire.VarintType), 1)), 512, 2},
	} {
		cr := &counting{r: bytes.NewReader(c.b)}
		r := NewReader(cr, testBound, NewDecoder(testCounts))
		h, err := r.ReadHead(testMaxName, VersionRequired)
		if err != nil {
			t.Fatalf("%s: %v", c.why, err)
		}
		// Without a payload, the trailer's first tag shows where it starts.
		read := len(c.b) - c.payload - c.trailer
		if c.payload == 0 {
			read++
		}
		if h.Payload != c.payload || h.Trailer != c.trailer || cr.n != read {
			t.Fatalf("%s: payload %d, trailer %d, read %d", c.why, h.Payload, h.Trailer, cr.n)
		}
		if _, err := h.Rest(); err != nil {
			t.Fatalf("%s: %v", c.why, err)
		}
	}
	// Without a payload, the trailer counts from its first tag, here of
	// two bytes: at its bound it is taken, one byte past refused, with only
	// that tag read beyond the head and no frame allocated.
	wide := func(n int) []byte {
		for l := n - 3; l >= 0; l-- {
			if f := lenField(1000, make([]byte, l)); len(f) == n {
				return f
			}
		}
		panic(n)
	}
	for _, n := range []int{MaxTrailer, MaxTrailer + 1} {
		b := frame(BodyQuery, lenField(1, []byte("q")), wide(n))
		cr := &counting{r: bytes.NewReader(b)}
		r := NewReader(cr, testBound, NewDecoder(testCounts))
		h, err := r.ReadHead(testMaxName, VersionRequired)
		if read := len(b) - n + 2; cr.n != read || cap(r.buf) != 0 {
			t.Fatalf("an absent payload's trailer of %d: read %d, want %d; frame %d", n, cr.n, read, cap(r.buf))
		}
		if n == MaxTrailer {
			if err != nil || h.Payload != 0 || h.Trailer != n {
				t.Fatalf("a trailer of %d: %v %+v", n, err, h)
			}
			if _, err := h.Rest(); err != nil {
				t.Fatal(err)
			}
		} else if !errors.Is(err, ErrMalformed) {
			t.Fatalf("a trailer of %d: %v", n, err)
		}
	}
	// One byte more is refused before any of the payload is read.
	b := frame(BodyCommand, lenField(1, id), lenField(2, []byte("c")), lenField(3, payload), trailer(MaxTrailer+1))
	cr := &counting{r: bytes.NewReader(b)}
	r := NewReader(cr, testBound, NewDecoder(testCounts))
	if _, err := r.ReadHead(testMaxName, VersionRequired); !errors.Is(err, ErrMalformed) || cr.n != len(b)-len(payload)-MaxTrailer-1 || cap(r.buf) != 0 {
		t.Fatalf("an oversize trailer: %v, read %d", err, cr.n)
	}
	// A malformed trailer is refused once read.
	for why, tr := range map[string][]byte{
		"a group":           protowire.AppendTag(nil, 4, protowire.StartGroupType),
		"a declared field":  lenField(1, []byte("q")),
		"a length past it":  {0x22, 5, 1},
		"a long varint":     {0x20, 0x81, 0x00},
		"an Envelope field": nil,
	} {
		b := frame(BodyQuery, lenField(1, []byte("q")), lenField(2, []byte{1}), tr)
		if why == "an Envelope field" {
			b = frame(BodyQuery, lenField(1, []byte("q")), lenField(2, []byte{1}))
			b = append(b, lenField(40, []byte{1})...)
			binary.BigEndian.PutUint32(b, uint32(len(b)-4))
		}
		if _, _, err := headOf(b, testBound); err == nil {
			t.Errorf("%s: taken", why)
		}
	}
}

// trailerOfBody is the length of the trailer of b, a command, query or
// channel open Decode took: its body's bytes past the fields it declares,
// which it writes again in the same form.
func trailerOfBody(b []byte) int {
	_, _, n := protowire.ConsumeField(b) // version
	_, _, m := protowire.ConsumeTag(b[n:])
	body, _ := protowire.ConsumeBytes(b[n+m:])
	env := &statepb.Envelope{}
	_ = proto.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(b, env)
	var size int
	switch x := env.Body.(type) {
	case *statepb.Envelope_Command:
		size = proto.Size(x.Command)
	case *statepb.Envelope_Query:
		size = proto.Size(x.Query)
	case *statepb.Envelope_OpenChannel:
		size = proto.Size(x.OpenChannel)
	}
	return len(body) - size
}
