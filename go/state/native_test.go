package state

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// nativeStore is a MemStore with a native transaction: string records
// staged per Update and committed after its rows, for the native tests.
type nativeStore struct {
	*MemStore
	mu      sync.Mutex
	records map[string]string
}

func newNativeStore(t testing.TB) *nativeStore {
	m, err := NewMemStore(MemLimits{})
	if err != nil {
		t.Fatal(err)
	}
	return &nativeStore{MemStore: m, records: map[string]string{}}
}

// records is a native handle: writes staged until the update commits.
type records struct {
	s      *nativeStore
	mu     sync.Mutex
	staged map[string]string
	sealed bool
}

func (r *records) Write(key, value string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sealed {
		return ErrTxDone
	}
	r.staged[key] = value
	return nil
}

func (r *records) Read(key string) (string, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sealed {
		return "", false, ErrTxDone
	}
	if v, ok := r.staged[key]; ok {
		return v, true, nil
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	v, ok := r.s.records[key]
	return v, ok, nil
}

type nativeMemTx struct {
	StoreTx
	h *records
}

func (t *nativeMemTx) Native() any { return t.h }
func (t *nativeMemTx) SealNative() {
	t.h.mu.Lock()
	t.h.sealed = true
	t.h.mu.Unlock()
}

func (s *nativeStore) Update(ctx context.Context, fn func(StoreTx) error) error {
	h := &records{s: s, staged: map[string]string{}}
	err := s.MemStore.Update(ctx, func(st StoreTx) error {
		t := &nativeMemTx{StoreTx: st, h: h}
		err := fn(t)
		t.SealNative()
		return err
	})
	if err != nil {
		return err
	}
	s.mu.Lock()
	for k, v := range h.staged {
		s.records[k] = v
	}
	s.mu.Unlock()
	return nil
}

func (s *nativeStore) committed(key string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.records[key]
	return v, ok
}

// NativeTestProbe is storetest's Probe for the store NewNativeTestStore
// makes.
type NativeTestProbe struct{}

func (NativeTestProbe) Write(n any, key, value string) error {
	return n.(*records).Write(key, value)
}
func (NativeTestProbe) Read(n any, key string) (string, bool, error) {
	return n.(*records).Read(key)
}
func (NativeTestProbe) ReadCommitted(s Store, key string) (string, bool, error) {
	v, ok := s.(*nativeStore).committed(key)
	return v, ok, nil
}

// NewNativeTestStore is a MemStore with a native transaction.
func NewNativeTestStore(t testing.TB) Store { return newNativeStore(t) }

// nativeCommands registers note (writes a record and a row, counting
// runs), note-refused (writes both, then rejects) and note-failed (writes
// both, then fails).
func nativeCommands(calls *int32, kept chan<- *records) func(*State) {
	write := func(c Call) error {
		atomic.AddInt32(calls, 1)
		h, ok := NativeTx[*records](c.Tx)
		if !ok {
			return errors.New("no native handle")
		}
		if kept != nil {
			kept <- h
		}
		if err := h.Write(string(c.Payload), "noted"); err != nil {
			return err
		}
		return c.Tx.Put("counter", string(c.Payload), []byte("1"))
	}
	return func(s *State) {
		must(s.Handle("note", func(_ context.Context, c Call) error { return write(c) }, Members))
		must(s.Handle("note-refused", func(_ context.Context, c Call) error {
			if err := write(c); err != nil {
				return err
			}
			return &Rejection{Code: "no", Message: "refused"}
		}, Members))
		must(s.Handle("note-failed", func(_ context.Context, c Call) error {
			if err := write(c); err != nil {
				return err
			}
			return errors.New("broken")
		}, Members))
	}
}

func nativeNode(t *testing.T, store Store, calls *int32, kept chan<- *records, opts ...Options) *State {
	o := Options{}
	if len(opts) > 0 {
		o = opts[0]
	}
	o.Store = store
	o.Collections = append(o.Collections, Collection{Name: "counter", Mode: Owned, Access: Members})
	return nodeWith(t, o, nativeCommands(calls, kept))
}

func TestNativeCommitsWithOutcome(t *testing.T) {
	store := newNativeStore(t)
	var calls int32
	p := newPair(t, nativeNode(t, store, &calls, nil))
	id := newID()
	if err := p.cl.Command(testCtx(t), id, "note", []byte("r1")); err != nil {
		t.Fatal(err)
	}
	if v, ok := store.committed("r1"); !ok || v != "noted" {
		t.Fatalf("the record: %q %v", v, ok)
	}
	key := CommandKey{Peer: p.member.key.Public, ID: id}
	if o, ok, err := store.Outcome(testCtx(t), key); err != nil || !ok || o.Rejected || o.Name != "note" {
		t.Fatalf("the outcome: %+v %v %v", o, ok, err)
	}
}

func TestNativeDiscardedOnRejection(t *testing.T) {
	store := newNativeStore(t)
	var calls int32
	p := newPair(t, nativeNode(t, store, &calls, nil))
	var rej *Rejection
	if err := p.cl.Command(testCtx(t), newID(), "note-refused", []byte("r1")); !errors.As(err, &rej) {
		t.Fatalf("got %v", err)
	}
	if _, ok := store.committed("r1"); ok {
		t.Fatal("a rejected command's record was kept")
	}
}

func TestNativeDiscardedOnHandlerError(t *testing.T) {
	store := newNativeStore(t)
	var calls int32
	p := newPair(t, nativeNode(t, store, &calls, nil))
	if err := p.cl.Command(testCtx(t), newID(), "note-failed", []byte("r1")); failureCode(err) != "internal" {
		t.Fatalf("got %v", err)
	}
	if _, ok := store.committed("r1"); ok {
		t.Fatal("a failed command's record was kept")
	}
}

func TestReplayDoesNotRewriteNative(t *testing.T) {
	store := newNativeStore(t)
	var calls int32
	p := newPair(t, nativeNode(t, store, &calls, nil))
	id := newID()
	for range 2 {
		if err := p.cl.Command(testCtx(t), id, "note", []byte("r1")); err != nil {
			t.Fatal(err)
		}
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("the handler ran %d times", n)
	}
}

func TestNativeReplayAfterExpiryRuns(t *testing.T) {
	store := newNativeStore(t)
	var calls int32
	node := nativeNode(t, store, &calls, nil)
	var advance atomic.Int64
	node.cmd.elapsed = func() time.Duration { return time.Duration(advance.Load()) }
	p := newPair(t, node)
	id := newID()
	if err := p.cl.Command(testCtx(t), id, "note", []byte("r1")); err != nil {
		t.Fatal(err)
	}
	advance.Store(int64(7*24*time.Hour + time.Second))
	// Expiry drops outcomes when room is needed; drop them now.
	if err := node.expire(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	if err := p.cl.Command(testCtx(t), id, "note", []byte("r1")); err != nil {
		t.Fatal(err)
	}
	if n := atomic.LoadInt32(&calls); n != 2 {
		t.Fatalf("after expiry the handler ran %d times, want 2", n)
	}
}

func TestNativeIndeterminateStopsState(t *testing.T) {
	store := &armedIndeterminate{Store: newNativeStore(t)}
	var calls int32
	node := nativeNode(t, store, &calls, nil)
	p := newPair(t, node)
	store.armed.Store(true)
	if err := p.cl.Command(testCtx(t), newID(), "note", []byte("r1")); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("got %v", err)
	}
	if err := node.Update(testCtx(t), func(Tx) error { return nil }); !errors.Is(err, ErrStopped) {
		t.Fatalf("after an indeterminate commit: %v", err)
	}
}

func TestNativeNilWithoutSupport(t *testing.T) {
	for _, store := range []Store{memStore(t)} {
		st := openState(t, Options{Store: store, Collections: []Collection{owned}})
		if err := st.Update(testCtx(t), func(tx Tx) error {
			if n := tx.Native(); n != nil {
				t.Errorf("%T: a native handle %T", store, n)
			}
			if _, ok := NativeTx[*records](tx); ok {
				t.Errorf("%T: NativeTx found a handle", store)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNativeTxTyped(t *testing.T) {
	st := openState(t, Options{Store: newNativeStore(t), Collections: []Collection{owned}})
	if err := st.Update(testCtx(t), func(tx Tx) error {
		if _, ok := NativeTx[*records](tx); !ok {
			t.Error("NativeTx missed the handle")
		}
		if _, ok := NativeTx[*nativeStore](tx); ok {
			t.Error("NativeTx with the wrong type found a handle")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// A handle kept by a goroutine fails once the handler returned: the State
// seals it before it records the outcome.
func TestNativeHandleDoneBeforeCommit(t *testing.T) {
	store := &sealWatch{nativeStore: newNativeStore(t)}
	var calls int32
	kept := make(chan *records, 1)
	p := newPair(t, nativeNode(t, store, &calls, kept))
	if err := p.cl.Command(testCtx(t), newID(), "note", []byte("r1")); err != nil {
		t.Fatal(err)
	}
	h := <-kept
	if err := h.Write("late", "v"); !errors.Is(err, ErrTxDone) {
		t.Fatalf("a kept handle: %v", err)
	}
	if !store.sealedFirst.Load() {
		t.Fatal("the outcome was recorded before the handle was sealed")
	}
}

// sealWatch records whether the native handle was sealed when the outcome
// was put.
type sealWatch struct {
	*nativeStore
	sealedFirst atomic.Bool
}

func (s *sealWatch) Update(ctx context.Context, fn func(StoreTx) error) error {
	return s.nativeStore.Update(ctx, func(st StoreTx) error {
		return fn(&sealWatchTx{nativeMemTx: st.(*nativeMemTx), w: s})
	})
}

type sealWatchTx struct {
	*nativeMemTx
	w *sealWatch
}

func (t *sealWatchTx) PutOutcome(k CommandKey, o Outcome) error {
	t.h.mu.Lock()
	sealed := t.h.sealed
	t.h.mu.Unlock()
	t.w.sealedFirst.Store(sealed)
	return t.nativeMemTx.PutOutcome(k, o)
}
