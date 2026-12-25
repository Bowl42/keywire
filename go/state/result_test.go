package state

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/statewire"
)

// resultNode registers make, which writes its payload and answers a
// result naming its run; refuse, which sets a result and rejects; and
// big, which writes and sets a result as long as its payload.
func resultNode(t *testing.T, calls *atomic.Int32, opts Options) *State {
	opts.Collections = append(opts.Collections, owned)
	node := openState(t, opts)
	must(node.Handle("make", func(ctx context.Context, c Call) error {
		n := calls.Add(1)
		if err := c.Tx.Put("tasks", string(c.Payload), c.Payload); err != nil {
			return err
		}
		return c.SetResult(fmt.Appendf(nil, "made %s, run %d", c.Payload, n))
	}, Members))
	must(node.Handle("refuse", func(ctx context.Context, c Call) error {
		calls.Add(1)
		if err := c.SetResult([]byte("never sent")); err != nil {
			return err
		}
		return &Rejection{Code: "no", Message: "refused"}
	}, Members))
	// big sets a result of its payload's length in bytes, ignoring
	// SetResult's error.
	must(node.Handle("big", func(ctx context.Context, c Call) error {
		calls.Add(1)
		if err := c.Tx.Put("tasks", "big", nil); err != nil {
			return err
		}
		_ = c.SetResult(make([]byte, len(c.Payload)))
		return nil
	}, Members))
	return node
}

// A result commits with the outcome: a resend gets it again, the handler
// not run, and so does a read-back.
func TestCommandResultReturnedAndReplayed(t *testing.T) {
	var calls atomic.Int32
	p := newPair(t, resultNode(t, &calls, Options{}))
	id := newID()
	for i := range 2 {
		r, err := p.cl.CommandResult(testCtx(t), id, "make", []byte("a"))
		if err != nil || string(r) != "made a, run 1" {
			t.Fatalf("send %d: %q %v", i, r, err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("executed %d times", calls.Load())
	}
	if st, r, err := p.cl.OutcomeResult(testCtx(t), id); err != nil || st.State != OutcomeAccepted || string(r) != "made a, run 1" {
		t.Fatalf("read back: %+v %q %v", st, r, err)
	}
	// A command setting none answers an empty result.
	if r, err := p.cl.CommandResult(testCtx(t), newID(), "big", nil); err != nil || len(r) != 0 {
		t.Fatalf("no result: %q %v", r, err)
	}
}

// A duplicate waiting on the command in flight gets its result.
func TestCommandResultReachesInFlightDuplicate(t *testing.T) {
	node := openState(t, Options{Collections: []Collection{owned}})
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	must(node.Handle("slow", func(ctx context.Context, c Call) error {
		n := calls.Add(1)
		if n == 1 {
			close(started)
			<-release
		}
		return c.SetResult(fmt.Appendf(nil, "run %d", n))
	}, Members))
	p := newPair(t, node)
	id := newID()
	type answer struct {
		r   []byte
		err error
	}
	answers := make(chan answer, 2)
	send := func() {
		r, err := p.cl.CommandResult(testCtx(t), id, "slow", []byte("a"))
		answers <- answer{r, err}
	}
	go send()
	<-started
	go send()
	time.Sleep(50 * time.Millisecond)
	close(release)
	for range 2 {
		if a := <-answers; a.err != nil || string(a.r) != "run 1" {
			t.Fatalf("%q %v", a.r, a.err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("executed %d times", calls.Load())
	}
}

// A rejection carries no result, sent or read back.
func TestCommandResultNotOnRejection(t *testing.T) {
	var calls atomic.Int32
	p := newPair(t, resultNode(t, &calls, Options{}))
	id := newID()
	r, err := p.cl.CommandResult(testCtx(t), id, "refuse", nil)
	var rej *Rejection
	if !errors.As(err, &rej) || rej.Code != "no" || r != nil {
		t.Fatalf("%q %v", r, err)
	}
	if st, r, err := p.cl.OutcomeResult(testCtx(t), id); err != nil || st.State != OutcomeRejected || r != nil {
		t.Fatalf("read back: %+v %q %v", st, r, err)
	}
}

// A result past MaxCommandResult fails the command internal, whatever its
// handler returned: its writes discarded, nothing recorded, and the
// command may run again.
func TestCommandResultPastItsBound(t *testing.T) {
	var calls atomic.Int32
	node := resultNode(t, &calls, Options{Limits: Limits{MaxCommandResult: 8}})
	p := newPair(t, node)
	id := newID()
	if _, err := p.cl.CommandResult(testCtx(t), id, "big", make([]byte, 9)); failureCode(err) != "internal" {
		t.Fatalf("past the bound: %v", err)
	}
	if _, ok, _ := node.Get(testCtx(t), "tasks", "big"); ok {
		t.Fatal("a write committed with a result past its bound")
	}
	if st := readBack(t, p.cl, id); st.State != OutcomeUnknown {
		t.Fatalf("read back: %+v", st)
	}
	// Nothing recorded, the same id takes another payload: at the bound.
	if r, err := p.cl.CommandResult(testCtx(t), id, "big", make([]byte, 8)); err != nil || len(r) != 8 {
		t.Fatalf("at the bound: %d %v", len(r), err)
	}
}

// The results held together stay within MaxOutcomeBytes: past it a
// command is busy, its writes discarded, until outcomes expire.
func TestCommandResultsWithinOutcomeBytes(t *testing.T) {
	var calls atomic.Int32
	node := resultNode(t, &calls, Options{Limits: Limits{MaxCommandResult: 1024, MaxOutcomeBytes: 1024}})
	p := newPair(t, node)
	if _, err := p.cl.CommandResult(testCtx(t), newID(), "big", make([]byte, 600)); err != nil {
		t.Fatal(err)
	}
	if err := node.Update(testCtx(t), func(tx Tx) error { return tx.Delete("tasks", "big") }); err != nil {
		t.Fatal(err)
	}
	if _, err := p.cl.CommandResult(testCtx(t), newID(), "big", make([]byte, 600)); failureCode(err) != "busy" {
		t.Fatalf("past MaxOutcomeBytes: %v", err)
	}
	if _, ok, _ := node.Get(testCtx(t), "tasks", "big"); ok {
		t.Fatal("a busy command's write committed")
	}
	// What fits still goes.
	if _, err := p.cl.CommandResult(testCtx(t), newID(), "big", make([]byte, 400)); err != nil {
		t.Fatal(err)
	}
}

// An older Node's Accepted carries no result: the client reads it as
// empty. A newer one's may carry fields this client does not declare,
// which it skips, as an older client skips the result (spec/state.md,
// 5.6).
func TestCommandResultCompatible(t *testing.T) {
	dec := statewire.NewDecoder(statewire.Counts{PageEntries: 1, MaxCollections: 1})
	accepted := func(fields ...[]byte) []byte {
		// Envelope.command_result is 23; CommandResult.accepted 1.
		body := lenField(1, bytes.Join(fields, nil))
		return append([]byte{0x08, statewire.Version}, lenField(23, body)...)
	}
	for _, c := range []struct {
		fields [][]byte
		want   string
	}{
		{nil, ""},
		{[][]byte{lenField(1, []byte("link"))}, "link"},
		{[][]byte{lenField(1, []byte("link")), lenField(9, []byte("later"))}, "link"},
	} {
		env, err := dec.Decode(accepted(c.fields...))
		if err != nil || env.GetCommandResult().GetAccepted() == nil || string(env.GetCommandResult().GetAccepted().GetResult()) != c.want {
			t.Fatalf("%v: %v %v", c.fields, env, err)
		}
	}
}

// plainStore is a MemStore seen through Store and StoreTx alone, as a
// store written before results: it keeps none.
type plainStore struct{ Store }

type plainTx struct{ StoreTx }

func (p plainStore) Update(ctx context.Context, fn func(StoreTx) error) error {
	return p.Store.Update(ctx, func(tx StoreTx) error { return fn(plainTx{tx}) })
}

// With a store that cannot keep results, a command setting one fails
// internal, nothing of it recorded, so no resend can replay it without its
// result; one setting none, or an empty one, works as before.
func TestCommandResultNeedsResultStore(t *testing.T) {
	m, err := NewMemStore(MemLimits{})
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	node := resultNode(t, &calls, Options{Store: plainStore{m}})
	p := newPair(t, node)
	id := newID()
	if _, err := p.cl.CommandResult(testCtx(t), id, "make", []byte("a")); failureCode(err) != "internal" {
		t.Fatalf("a result the store cannot keep: %v", err)
	}
	if _, ok, _ := node.Get(testCtx(t), "tasks", "a"); ok {
		t.Fatal("a write committed with a result the store cannot keep")
	}
	if st := readBack(t, p.cl, id); st.State != OutcomeUnknown {
		t.Fatalf("read back: %+v", st)
	}
	for _, payload := range [][]byte{nil, make([]byte, 0, 1)} {
		// big sets a result of the payload's length: none here.
		id := newID()
		if r, err := p.cl.CommandResult(testCtx(t), id, "big", payload); err != nil || len(r) != 0 {
			t.Fatalf("no result: %q %v", r, err)
		}
		if st, r, err := p.cl.OutcomeResult(testCtx(t), id); err != nil || st.State != OutcomeAccepted || len(r) != 0 {
			t.Fatalf("read back: %+v %q %v", st, r, err)
		}
	}
}
