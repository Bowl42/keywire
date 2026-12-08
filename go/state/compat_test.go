package state

import (
	"bytes"
	"context"
	"encoding/binary"
	"sync"
	"testing"

	keywire "github.com/Bowl42/keywire/go"
	"github.com/Bowl42/keywire/go/internal/statewire"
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
