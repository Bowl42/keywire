package compress

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"testing"
	"time"
)

// memSink collects blocks; failAt makes the Reserve of that block fail.
type memSink struct {
	bytes.Buffer
	reserved int
	blocks   int
	failAt   int
}

var errDeadline = errors.New("deadline")

func (s *memSink) Reserve(n int, _ bool) (bool, error) {
	if s.reserved != 0 {
		panic("reserve while reserved")
	}
	s.blocks++
	if s.blocks == s.failAt {
		return false, errDeadline
	}
	s.reserved = n
	return false, nil
}

func (s *memSink) WriteReserved(p []byte, n int) error {
	if n != s.reserved || len(p) > n {
		panic("write beyond the reservation")
	}
	s.reserved = 0
	s.Write(p)
	return nil
}

func repetitive(r *rand.Rand, n int) []byte {
	words := []string{`{"type":"delta",`, `"seq":`, `"text":"`, "the ", "stream ", "chunk ", "value ", `"},`, "\n"}
	var b []byte
	for len(b) < n {
		if r.IntN(8) == 0 {
			b = append(b, byte(r.Uint32()))
			continue
		}
		b = append(b, words[r.IntN(len(words))]...)
	}
	return b[:n]
}

func TestRoundTrip(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for round := range 20 {
		sink := &memSink{}
		w := NewWriter(sink, nil)
		var want []byte
		for range 1 + r.IntN(60) {
			var p []byte
			switch r.IntN(4) {
			case 0:
				p = repetitive(r, 1+r.IntN(20))
			case 1:
				p = repetitive(r, 1+r.IntN(2000))
			case 2:
				p = repetitive(r, 1+r.IntN(200000))
			default:
				p = make([]byte, 1+r.IntN(70000))
				for i := range p {
					p[i] = byte(r.Uint32())
				}
			}
			w.SetCompression(r.IntN(4) != 0)
			if n, err := w.Write(p); n != len(p) || err != nil {
				t.Fatal(n, err)
			}
			want = append(want, p...)
		}
		// Read in pieces of every size, including one byte at a time.
		rd := NewReader(&sink.Buffer)
		var got []byte
		buf := make([]byte, 1+r.IntN(5000))
		if round == 0 {
			buf = buf[:1]
		}
		for {
			n, err := rd.Read(buf)
			got = append(got, buf[:n]...)
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("round %d: %d bytes back of %d", round, len(got), len(want))
		}
	}
}

// TestWriteWhole: a block whose credit is not had is not sent at all, and
// the write reports the data sent before it.
func TestWriteWhole(t *testing.T) {
	sink := &memSink{failAt: 3}
	w := NewWriter(sink, nil)
	p := bytes.Repeat([]byte("x"), 3*MaxBlock)
	n, err := w.Write(p)
	if n != 2*MaxBlock || !errors.Is(err, errDeadline) {
		t.Fatal(n, err)
	}
	got, err := io.ReadAll(NewReader(&sink.Buffer))
	if err != nil || len(got) != 2*MaxBlock {
		t.Fatal(len(got), err)
	}
}

// TestBudget: writers past the budget take room from those used longest
// ago, their encoders first and then their contexts; what each wrote
// still decodes, and the budget never holds more than its limit.
func TestBudget(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	budget := NewBudget(2*EncoderBytes+3*WindowBytes, 0)
	const n = 8
	sinks := make([]*memSink, n)
	writers := make([]*Writer, n)
	wants := make([][]byte, n)
	for i := range writers {
		sinks[i] = &memSink{}
		writers[i] = NewWriter(sinks[i], budget)
	}
	for range 2000 {
		i := r.IntN(n)
		if r.IntN(4) != 0 {
			i = r.IntN(3) // a few busy ones
		}
		p := repetitive(r, 1+r.IntN(300))
		if _, err := writers[i].Write(p); err != nil {
			t.Fatal(err)
		}
		wants[i] = append(wants[i], p...)
		if u := budget.Used(); u > 2*EncoderBytes+3*WindowBytes {
			t.Fatalf("budget holds %d", u)
		}
		checkBudget(t, budget, writers)
	}
	plain := 0
	for i := range writers {
		got, err := io.ReadAll(NewReader(&sinks[i].Buffer))
		if err != nil || !bytes.Equal(got, wants[i]) {
			t.Fatalf("writer %d: %d of %d bytes: %v", i, len(got), len(wants[i]), err)
		}
		writers[i].Close()
		_ = plain
	}
	if u := budget.Used(); u != 0 {
		t.Fatalf("closed writers left %d bytes held", u)
	}
	// With no room for one encoder, blocks go plain.
	sink := &memSink{}
	w := NewWriter(sink, NewBudget(EncoderBytes-1, 0))
	_, _ = w.Write(bytes.Repeat([]byte("abcd"), 100))
	if b := sink.Bytes(); b[0]&1 != 1 {
		t.Fatal("block not plain without room for an encoder")
	}
}

// TestBudgetRatio: an encoder taken back from the context it kept
// compresses as one kept all along.
func TestBudgetRatio(t *testing.T) {
	msgs := jsonLog(4, 300_000)
	kept, swapped := &memSink{}, &memSink{}
	wk := NewWriter(kept, nil)
	budget := NewBudget(EncoderBytes+2*WindowBytes, 0)
	ws, other := NewWriter(swapped, budget), NewWriter(&memSink{}, budget)
	for _, m := range msgs {
		_, _ = wk.Write(m)
		_, _ = ws.Write(m)
		_, _ = other.Write(m) // takes the encoder from ws every time
	}
	t.Logf("kept %d bytes, handed over every message %d", kept.Len(), swapped.Len())
	if swapped.Len() > kept.Len()*101/100 {
		t.Fatalf("handed over: %d bytes, kept: %d", swapped.Len(), kept.Len())
	}
	got, err := io.ReadAll(NewReader(&swapped.Buffer))
	if err != nil || !bytes.Equal(got, bytes.Join(msgs, nil)) {
		t.Fatal(err)
	}
}

// TestBomb: a small body cannot make a block produce more than its size.
func TestBomb(t *testing.T) {
	// One literal then matches of 258 at distance 1: 65536 bytes from a
	// few hundred bits.
	syms := lit("a")
	for n := 1; n < MaxBlock; n += 258 {
		syms = append(syms, match(min(258, max(3, MaxBlock-n)), 1))
	}
	var w bitWriter
	w.fixedBlock(false, syms)
	body := w.syncFlush()
	if len(body) > 500 {
		t.Fatalf("body %d bytes", len(body))
	}
	got, err := decodeAll(deflateBlock(MaxBlock, body))
	if err != nil || len(got) != MaxBlock {
		t.Fatal(len(got), err)
	}
	// Claiming less than it makes, it is refused at the first byte past.
	got, err = decodeAll(deflateBlock(1000, body))
	if !errors.Is(err, ErrCorrupt) || len(got) != 0 {
		t.Fatal(len(got), err)
	}
}

// decodeStd decodes wire with compress/flate, as a lenient reference.
func decodeStd(wire []byte) ([]byte, bool) {
	var stream bytes.Buffer
	var out []byte
	fr := flate.NewReader(&stream)
	for len(wire) > 0 {
		v, n := binary.Uvarint(wire)
		if n <= 0 || v < 2 || v > MaxBlock*2+1 {
			return out, false
		}
		wire = wire[n:]
		size := int(v / 2)
		if v&1 == 1 {
			if len(wire) < size {
				return out, false
			}
			out = append(out, wire[:size]...)
			wire = wire[size:]
			continue
		}
		l, n := binary.Uvarint(wire)
		if n <= 0 || int(l) > len(wire)-n {
			return out, false
		}
		stream.Write(wire[n : n+int(l)])
		stream.Write(syncMarker[:])
		wire = wire[n+int(l):]
		b := make([]byte, size)
		if _, err := io.ReadFull(fr, b); err != nil {
			return out, false
		}
		out = append(out, b...)
	}
	return out, true
}

func FuzzReader(f *testing.F) {
	for _, v := range genVectors() {
		b, _ := hexDecode(v.Wire)
		if len(b) < 4096 {
			f.Add(b)
		}
	}
	f.Fuzz(func(t *testing.T, wire []byte) {
		got, err := decodeAll(wire)
		if err != nil && !errors.Is(err, ErrCorrupt) {
			t.Fatal(err)
		}
		if err == nil {
			// What is taken, the reference takes alike.
			std, ok := decodeStd(wire)
			if !ok || !bytes.Equal(std, got) {
				t.Fatalf("reference: ok %v, %d bytes, ours %d", ok, len(std), len(got))
			}
		}
	})
}

func hexDecode(s string) ([]byte, error) { return hex.DecodeString(s) }

// TestCloseMidBody: Close inside a block ends reading for good.
func TestCloseMidBody(t *testing.T) {
	block, _ := NewEncoder().AppendDeflate(nil, bytes.Repeat([]byte("abc"), 1000))
	src := &stallReader{data: block[:len(block)/2]}
	r := NewReader(src)
	if _, err := r.Read(make([]byte, 10)); !errors.Is(err, errStall) {
		t.Fatal(err)
	}
	r.Close()
	src.data = block[len(block)/2:]
	for range 2 {
		if _, err := r.Read(make([]byte, 10)); !errors.Is(err, ErrClosed) {
			t.Fatal(err)
		}
	}
}

var errStall = errors.New("stall")

// stallReader returns its data, then errStall until given more.
type stallReader struct{ data []byte }

func (s *stallReader) Read(p []byte) (int, error) {
	if len(s.data) == 0 {
		return 0, errStall
	}
	n := copy(p, s.data)
	s.data = s.data[n:]
	return n, nil
}

// TestBudgetIdle: a writer idle for the budget's idle time gives its
// encoder up and keeps its context; writing again takes one back from it.
func TestBudgetIdle(t *testing.T) {
	budget := NewBudget(4<<20, 30*time.Millisecond)
	sink := &memSink{}
	w := NewWriter(sink, budget)
	msgs := jsonLog(6, 20_000)
	half := len(msgs) / 2
	for _, m := range msgs[:half] {
		_, _ = w.Write(m)
	}
	if u := budget.Used(); u != EncoderBytes {
		t.Fatalf("writing: %d bytes held", u)
	}
	deadline := time.Now().Add(2 * time.Second)
	for budget.Used() != WindowBytes {
		if time.Now().After(deadline) {
			t.Fatalf("idle: %d bytes held", budget.Used())
		}
		time.Sleep(5 * time.Millisecond)
	}
	for _, m := range msgs[half:] {
		_, _ = w.Write(m)
	}
	got, err := io.ReadAll(NewReader(&sink.Buffer))
	if err != nil || !bytes.Equal(got, bytes.Join(msgs, nil)) {
		t.Fatal(err)
	}
	w.Close()
	if u := budget.Used(); u != 0 {
		t.Fatalf("closed: %d bytes held", u)
	}
}

// skipRun writes msgs through a Writer and returns the deflate blocks'
// share of the data and the wire.
func skipRun(t *testing.T, msgs [][]byte) (deflated float64, wire *memSink) {
	t.Helper()
	sink := &memSink{}
	w := NewWriter(sink, nil)
	raw, def := 0, 0
	for _, m := range msgs {
		before := sink.Len()
		_, _ = w.Write(m)
		if sink.Bytes()[before]&1 == 0 {
			def += len(m)
		}
		raw += len(m)
	}
	got, err := io.ReadAll(NewReader(bytes.NewReader(sink.Bytes())))
	if err != nil || !bytes.Equal(got, bytes.Join(msgs, nil)) {
		t.Fatal(err)
	}
	return float64(def) / float64(raw), sink
}

// TestSkipIncompressible: a stream whose data does not compress sends it
// plain, probing again now and then; one whose data does is never
// skipped; one that turns compressible again compresses again.
func TestSkipIncompressible(t *testing.T) {
	inc := incompressible()
	for _, name := range []string{"random", "vp9-like", "deflated"} {
		share, _ := skipRun(t, inc[name])
		t.Logf("%s: %.1f%% of the data deflated", name, 100*share)
		if share > 0.15 {
			t.Errorf("%s: %.1f%% deflated", name, 100*share)
		}
	}
	for _, w := range workloads() {
		if share, _ := skipRun(t, w.msgs); share != 1 {
			t.Errorf("%s: only %.1f%% deflated", w.name, 100*share)
		}
	}
	// Incompressible, then JSON: compressed again within the backoff.
	msgs := append(append([][]byte(nil), inc["random"][:8]...), jsonLog(40, 2<<20)...)
	sink := &memSink{}
	w := NewWriter(sink, nil)
	for _, m := range msgs[:8] {
		_, _ = w.Write(m)
	}
	plainAfter := 0
	for i, m := range msgs[8:] {
		before := sink.Len()
		_, _ = w.Write(m)
		if sink.Bytes()[before]&1 == 1 {
			plainAfter = i
		}
	}
	if plainAfter > 3000 {
		t.Errorf("JSON sent plain up to message %d after the random data", plainAfter)
	}
}

// TestBudgetHoldsAll: a writer whose encoder went away holds no block
// buffers either, nor does the encoder it gave back to the pool.
func TestBudgetHoldsAll(t *testing.T) {
	budget := NewBudget(4<<20, 20*time.Millisecond)
	w := NewWriter(&memSink{}, budget)
	for _, m := range jsonLog(7, 200_000) {
		_, _ = w.Write(m)
	}
	_, _ = w.Write(bytes.Repeat([]byte("x"), 40_000))
	deadline := time.Now().Add(2 * time.Second)
	for budget.Used() != WindowBytes && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if budget.Used() != WindowBytes || w.enc != nil {
		t.Fatalf("idle: %d bytes held, encoder %v", budget.Used(), w.enc != nil)
	}
	d := deflaters.Get().(*deflater)
	if cap(d.out.buf) != 0 {
		t.Fatalf("pooled encoder keeps an output of %d bytes", cap(d.out.buf))
	}
}

// failSink fails every Reserve while fail is set.
type failSink struct {
	memSink
	fail bool
}

func (s *failSink) Reserve(n int, _ bool) (bool, error) {
	if s.fail {
		return false, errDeadline
	}
	return s.memSink.Reserve(n, false)
}

// TestBudgetEmptyContext: an encoder that never wrote leaves no charge
// once taken: its writer has no context to keep.
func TestBudgetEmptyContext(t *testing.T) {
	budget := NewBudget(EncoderBytes, 20*time.Millisecond)
	sink := &failSink{fail: true}
	w := NewWriter(sink, budget)
	if _, err := w.Write([]byte("first")); err == nil {
		t.Fatal("reserve did not fail")
	}
	deadline := time.Now().Add(2 * time.Second)
	for budget.Used() == EncoderBytes && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if u := budget.Used(); u != 0 {
		t.Fatalf("an empty context holds %d bytes", u)
	}
	sink.fail = false
	msg := bytes.Repeat([]byte("abcd"), 100)
	if _, err := w.Write(msg); err != nil {
		t.Fatal(err)
	}
	if b := sink.Bytes(); b[0]&1 != 0 {
		t.Fatal("no encoder to be had after the empty context went")
	}
	// The same through another writer taking room.
	b2 := NewBudget(EncoderBytes, 0)
	s1 := &failSink{fail: true}
	w1, w2 := NewWriter(s1, b2), NewWriter(&memSink{}, b2)
	_, _ = w1.Write([]byte("first"))
	sink2 := &memSink{}
	w2.dst = sink2
	_, _ = w2.Write(msg)
	if sink2.Bytes()[0]&1 != 0 || b2.Used() != EncoderBytes {
		t.Fatalf("taking an empty writer's encoder: %d bytes held, block %x", b2.Used(), sink2.Bytes()[0])
	}
}

// checkBudget checks that the budget counts exactly what its writers hold:
// an encoder each with one, a context each keeping a non-empty one, and
// that it lists exactly the writers holding something.
func checkBudget(t *testing.T, b *Budget, writers []*Writer) {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	total := 0
	for _, w := range writers {
		want := 0
		switch {
		case w.enc != nil:
			want = EncoderBytes
		case len(w.ctx) > 0:
			want = WindowBytes
		}
		_, listed := b.holders[w]
		if w.held != want || listed != (want > 0) {
			t.Fatalf("writer holds %d, counted %d, listed %v", want, w.held, listed)
		}
		total += want
	}
	if total != b.used {
		t.Fatalf("budget counts %d, writers hold %d", b.used, total)
	}
}

// TestSkipCountsSentOnly: a plain block not sent (its Reserve failed)
// does not use up the plain run.
func TestSkipCountsSentOnly(t *testing.T) {
	sink := &failSink{}
	w := NewWriter(sink, nil)
	rnd := incompressible()["random"]
	_, _ = w.Write(rnd[0]) // 16 KiB sampled: the next 64 KiB go plain
	sink.fail = true
	for range 8 {
		if _, err := w.Write(rnd[1]); err == nil {
			t.Fatal("reserve did not fail")
		}
	}
	sink.fail = false
	before := sink.Len()
	_, _ = w.Write(rnd[2])
	if sink.Bytes()[before]&1 != 1 {
		t.Fatal("failed writes used up the plain run")
	}
}
