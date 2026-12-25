package state

import (
	"bytes"
	"context"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/statewire"
	"google.golang.org/protobuf/encoding/protowire"
)

// These tests hold the State wire's compatibility (spec/state.md, 5.6): a
// message within a body skips the fields it does not declare, and a
// request's trailer is bounded before its payload is read.

// withTrailer is a request's first message, its body's fields then a
// trailer, as it travels.
func withTrailer(body protowire.Number, fields, trailer []byte) []byte {
	m := append([]byte{0x08, statewire.Version}, lenField(body, append(append([]byte{}, fields...), trailer...))...)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(m))), m...)
}

// trailerOf is one undeclared field, numbered num, of exactly n bytes.
func trailerOf(num protowire.Number, n int) []byte {
	for l := n - 2; l >= 0; l-- {
		if f := lenField(num, make([]byte, l)); len(f) == n {
			return f
		}
	}
	panic(n)
}

func TestUndeclaredFieldsAreSkipped(t *testing.T) {
	var mu sync.Mutex
	var got []byte
	var declared []int
	admit := func(_ context.Context, _ keywire.Peer, _ string, n int) (func(), error) {
		mu.Lock()
		declared = append(declared, n)
		mu.Unlock()
		return func() {}, nil
	}
	p := newPair(t, nodeWith(t, Options{}, func(s *State) {
		must(s.Handle("put", func(_ context.Context, c Call) error {
			mu.Lock()
			got = bytes.Clone(c.Payload)
			mu.Unlock()
			return nil
		}, Members, WithAdmit(admit)))
		must(s.HandleQuery("echo", echo{}, Members, WithAdmit(admit)))
	}))

	id := newID()
	cmd := withTrailer(statewire.BodyCommand, bytes.Join([][]byte{lenField(1, id[:]), lenField(2, []byte("put")), lenField(3, []byte("payload"))}, nil),
		append(trailerOf(4, statewire.MaxTrailer-2), protowire.AppendVarint(protowire.AppendTag(nil, 5, protowire.VarintType), 1)...))
	x := raw(t, p.member, p.node, nil)
	if _, err := x.st.Write(cmd); err != nil {
		t.Fatal(err)
	}
	env, _, err := x.r.Read()
	if err != nil || env.GetCommandResult().GetAccepted() == nil {
		t.Fatalf("a command with a trailer: %v %v", env, err)
	}
	mu.Lock()
	if string(got) != "payload" {
		t.Fatalf("payload %q", got)
	}
	mu.Unlock()

	// A query whose args are absent, its trailer straight after the name;
	// and one whose args come first.
	for _, c := range []struct {
		fields []byte
		answer string
	}{
		{lenField(1, []byte("echo")), ""},
		{append(lenField(1, []byte("echo")), lenField(2, []byte("ab"))...), "ba"},
	} {
		x := raw(t, p.member, p.node, nil)
		if _, err := x.st.Write(withTrailer(statewire.BodyQuery, c.fields, trailerOf(9, 40))); err != nil {
			t.Fatal(err)
		}
		env, _, err := x.r.Read()
		if err != nil || env.GetQueryResult() == nil || string(env.GetQueryResult().GetData()) != c.answer {
			t.Fatalf("a query with a trailer: %v %v", env, err)
		}
	}
	// Admit is told the payload's length only, never the trailer's.
	mu.Lock()
	defer mu.Unlock()
	if len(declared) != 3 || declared[0] != len("payload") || declared[1] != 0 || declared[2] != 2 {
		t.Fatalf("declared %v", declared)
	}
}

// A trailer past MaxTrailer resets the stream with code 0 before Admit
// is asked.
func TestTrailerPastItsBoundRefused(t *testing.T) {
	q := &quota{}
	p := newPair(t, nodeWith(t, Options{}, func(s *State) {
		must(s.HandleQuery("echo", echo{}, Members, WithAdmit(q.admit)))
	}))
	x := raw(t, p.member, p.node, nil)
	if _, err := x.st.Write(withTrailer(statewire.BodyQuery, append(lenField(1, []byte("echo")), lenField(2, []byte("ab"))...), trailerOf(9, statewire.MaxTrailer+1))); err != nil {
		t.Fatal(err)
	}
	if c := resetCode(t, x); c != 0 {
		t.Fatalf("reset %d", c)
	}
	if asked, _, _, _, _ := q.counts(); asked != 0 {
		t.Fatalf("Admit asked %d times", asked)
	}
}

// requestWithTrailer is a whole request of kind to route, its payload
// then a trailer of trailer bytes; and the length of its head, everything
// before the payload.
func requestWithTrailer(kind, route string, payload []byte, trailer int) ([]byte, int) {
	var body protowire.Number
	var fields []byte
	switch kind {
	case "query":
		body, fields = statewire.BodyQuery, lenField(1, []byte(route))
	case "channel":
		body, fields = statewire.BodyOpenChannel, lenField(1, []byte(route))
	default:
		id := newID()
		body, fields = statewire.BodyCommand, append(lenField(1, id[:]), lenField(2, []byte(route))...)
	}
	payloadNum := protowire.Number(2)
	if kind == "command" {
		payloadNum = 3
	}
	b := withTrailer(body, append(fields, lenField(payloadNum, payload)...), trailerOf(9, trailer))
	return b, len(b) - len(payload) - trailer
}

// A trailer is read within the route's read timeout: one trickled past it
// resets the stream as a payload cut short, the admission released once
// and no handler started.
func TestReadTimeoutBoundsASlowTrailer(t *testing.T) {
	for _, kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			q := &quota{}
			var started atomic.Int32
			node := timedNode(t, Options{RequestTimeout: 30 * time.Second}, q, &started, WithReadTimeout(time.Second))
			p := newPair(t, node)
			const trailer = 100
			b, _ := requestWithTrailer(kind, "r", []byte("ab"), trailer)
			x := raw(t, p.member, p.node, nil)
			// All but the trailer's value, which then comes a byte at a time.
			if _, err := x.st.Write(b[:len(b)-trailer+2]); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { _, n, _, _, _ := q.counts(); return n == 1 })
			start := time.Now()
			dribble(t, x, trailer-2, 100*time.Millisecond)
			if code := resetCode(t, x); code != codeInvalid {
				t.Fatalf("reset %d; want invalid", code)
			}
			if took := time.Since(start); took < 800*time.Millisecond || took > 5*time.Second {
				t.Fatalf("interrupted after %v; want about 1s", took)
			}
			q.settled(t, 1)
			time.Sleep(50 * time.Millisecond)
			if n := started.Load(); n != 0 {
				t.Fatalf("%d handlers started", n)
			}
		})
	}
}

// A request refused by its cap or its Admit is answered with only its
// head sent: neither its payload nor its trailer is read.
func TestTrailerUnreadWhenRefused(t *testing.T) {
	for _, kind := range kinds {
		for _, refusal := range []string{"too_large", "over_quota"} {
			t.Run(kind+"/"+refusal, func(t *testing.T) {
				q := &quota{}
				payload := []byte("ab")
				if refusal == "over_quota" {
					q.bound = 1
				} else {
					payload = make([]byte, 17)
				}
				var started atomic.Int32
				p := newPair(t, timedNode(t, Options{}, q, &started, WithMaxPayload(16)))
				b, head := requestWithTrailer(kind, "r", payload, statewire.MaxTrailer)
				code, _, err := rawAnswer(t, p, b[:head])
				if err != nil || code != refusal {
					t.Fatalf("answered %q, %v; want %s", code, err, refusal)
				}
				if started.Load() != 0 {
					t.Fatal("a handler started")
				}
			})
		}
	}
}

// A command's trailer is not part of it: resent without one, or with
// another, under the same id, it replays the recorded outcome, its digest
// the same, and runs once.
func TestTrailerLeavesTheCommandAlone(t *testing.T) {
	var runs atomic.Int32
	p := newPair(t, nodeWith(t, Options{}, func(s *State) {
		must(s.Handle("put", func(context.Context, Call) error {
			runs.Add(1)
			return &Rejection{Code: "no", Message: "recorded"}
		}, Members))
	}))
	id := newID()
	fields := bytes.Join([][]byte{lenField(1, id[:]), lenField(2, []byte("put")), lenField(3, []byte("payload"))}, nil)
	for i, tr := range [][]byte{trailerOf(4, 100), nil, trailerOf(7, 30)} {
		x := raw(t, p.member, p.node, nil)
		if _, err := x.st.Write(withTrailer(statewire.BodyCommand, fields, tr)); err != nil {
			t.Fatal(err)
		}
		env, _, err := x.r.Read()
		if err != nil || env.GetCommandResult().GetRejected().GetMessage() != "recorded" {
			t.Fatalf("send %d: %v %v", i, env, err)
		}
	}
	if n := runs.Load(); n != 1 {
		t.Fatalf("ran %d times", n)
	}
}
