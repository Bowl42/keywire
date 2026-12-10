package state

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// unlockedNode registers slow, an unlocked command that writes its
// payload in a transaction of its own, signals started and waits for
// release before it sets a result naming its run; and put, a locked
// command writing its payload.
func unlockedNode(t *testing.T, opts Options, calls *atomic.Int32, started, release chan struct{}) *State {
	opts.Collections = append(opts.Collections, owned)
	node := openState(t, opts)
	var once sync.Once
	must(node.HandleUnlocked("slow", func(ctx context.Context, c UnlockedCall) error {
		n := calls.Add(1)
		if err := node.Update(ctx, func(tx Tx) error { return tx.Put("tasks", string(c.Payload), c.Payload) }); err != nil {
			return err
		}
		once.Do(func() { close(started) })
		select {
		case <-release:
		case <-ctx.Done():
			return ctx.Err()
		}
		return c.SetResult(fmt.Appendf(nil, "run %d", n))
	}, Members))
	must(node.Handle("put", func(ctx context.Context, c Call) error {
		return c.Tx.Put("tasks", string(c.Payload), c.Payload)
	}, Members))
	return node
}

// While an unlocked handler runs, other writes go on: an Update and a
// locked command commit before it returns.
func TestUnlockedCommandHoldsNoWriteLock(t *testing.T) {
	var calls atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	node := unlockedNode(t, Options{}, &calls, started, release)
	p := newPair(t, node)
	done := make(chan error, 1)
	go func() { done <- p.cl.Command(testCtx(t), newID(), "slow", []byte("a")) }()
	<-started
	ctx, cancel := context.WithTimeout(testCtx(t), 5*time.Second)
	defer cancel()
	if err := node.Update(ctx, func(tx Tx) error { return tx.Put("tasks", "b", nil) }); err != nil {
		t.Fatalf("an Update while the handler runs: %v", err)
	}
	if err := p.cl.Command(ctx, newID(), "put", []byte("c")); err != nil {
		t.Fatalf("a locked command while the handler runs: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := node.Get(testCtx(t), "tasks", "a"); !ok {
		t.Fatal("the handler's own write did not commit")
	}
}

// A resend of a key in flight waits for its run and gets its result, the
// handler not run twice; once recorded, a resend and a read-back get it
// too.
func TestUnlockedCommandRunsOncePerKey(t *testing.T) {
	var calls atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	p := newPair(t, unlockedNode(t, Options{}, &calls, started, release))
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
	if st := readBack(t, p.cl, id); st.State != OutcomePending {
		t.Fatalf("read back in flight: %v", st.State)
	}
	go send()
	time.Sleep(50 * time.Millisecond)
	close(release)
	for range 2 {
		if a := <-answers; a.err != nil || string(a.r) != "run 1" {
			t.Fatalf("%q %v", a.r, a.err)
		}
	}
	if r, err := p.cl.CommandResult(testCtx(t), id, "slow", []byte("a")); err != nil || string(r) != "run 1" {
		t.Fatalf("resent once recorded: %q %v", r, err)
	}
	if st, r, err := p.cl.OutcomeResult(testCtx(t), id); err != nil || st.State != OutcomeAccepted || string(r) != "run 1" {
		t.Fatalf("read back: %+v %q %v", st, r, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("executed %d times", calls.Load())
	}
}

// A rejection is recorded and replayed, its handler's own writes kept; an
// error records nothing, so a resend runs the handler again.
func TestUnlockedCommandRejectionAndError(t *testing.T) {
	node := openState(t, Options{Collections: []Collection{owned}})
	var calls atomic.Int32
	must(node.HandleUnlocked("refuse", func(ctx context.Context, c UnlockedCall) error {
		calls.Add(1)
		if err := node.Update(ctx, func(tx Tx) error { return tx.Put("tasks", "refused", nil) }); err != nil {
			return err
		}
		return &Rejection{Code: "no", Message: "refused"}
	}, Members))
	var fails atomic.Int32
	must(node.HandleUnlocked("flaky", func(ctx context.Context, c UnlockedCall) error {
		if fails.Add(1) == 1 {
			return errors.New("not yet")
		}
		return nil
	}, Members))
	p := newPair(t, node)
	id := newID()
	for i := range 2 {
		var rej *Rejection
		if err := p.cl.Command(testCtx(t), id, "refuse", nil); !errors.As(err, &rej) || rej.Code != "no" {
			t.Fatalf("send %d: %v", i, err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("executed %d times", calls.Load())
	}
	if st := readBack(t, p.cl, id); st.State != OutcomeRejected {
		t.Fatalf("read back: %v", st.State)
	}
	if _, ok, _ := node.Get(testCtx(t), "tasks", "refused"); !ok {
		t.Fatal("a rejection undid the handler's own write")
	}
	id = newID()
	if err := p.cl.Command(testCtx(t), id, "flaky", nil); failureCode(err) != "internal" {
		t.Fatalf("first run: %v", err)
	}
	if st := readBack(t, p.cl, id); st.State != OutcomeUnknown {
		t.Fatalf("read back after an error: %v", st.State)
	}
	if err := p.cl.Command(testCtx(t), id, "flaky", nil); err != nil || fails.Load() != 2 {
		t.Fatalf("resent: %v, run %d times", err, fails.Load())
	}
}

// Past UnlockedCommanding unlocked commands in flight another is busy, its
// handler not run; locked commands, under Commanding, still run.
func TestUnlockedCommandingCapBusy(t *testing.T) {
	var calls atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	p := newPair(t, unlockedNode(t, Options{Limits: Limits{Commanding: 1, UnlockedCommanding: 1}}, &calls, started, release))
	done := make(chan error, 1)
	go func() { done <- p.cl.Command(testCtx(t), newID(), "slow", []byte("a")) }()
	<-started
	if err := p.cl.Command(testCtx(t), newID(), "slow", []byte("b")); failureCode(err) != "busy" {
		t.Fatalf("past the cap: %v", err)
	}
	if err := p.cl.Command(testCtx(t), newID(), "put", []byte("c")); err != nil {
		t.Fatalf("a locked command: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("executed %d times", calls.Load())
	}
}
