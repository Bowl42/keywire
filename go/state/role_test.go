package state

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/statepb"
	"github.com/openvandra/keywire/go/internal/stateshared"
	"github.com/openvandra/keywire/go/internal/statewire"
)

// fakeFeed is a role feed a test drives, with the semantics of
// keywire.RoleFeed: generations rise on every change, signals coalesce.
type fakeFeed struct {
	mu      sync.Mutex
	state   keywire.RoleState
	changed chan struct{}
}

func newFakeFeed(role keywire.Role) *fakeFeed {
	s := keywire.RoleState{Role: role, Generation: 1}
	if role == keywire.RoleOwner {
		s.OwnerSince = 1
	}
	if role != keywire.RoleNone {
		s.AdmittedSince = 1
	}
	return &fakeFeed{state: s, changed: make(chan struct{}, 1)}
}

func (f *fakeFeed) State() keywire.RoleState {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state
}

func (f *fakeFeed) Changed() <-chan struct{} { return f.changed }

func (f *fakeFeed) set(role keywire.Role) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := &f.state
	if s.Closed || s.Role == role {
		return
	}
	s.Generation++
	if role == keywire.RoleOwner {
		s.OwnerSince = s.Generation
	}
	if role != keywire.RoleNone && s.Role == keywire.RoleNone {
		s.AdmittedSince = s.Generation
	}
	s.Role = role
	select {
	case f.changed <- struct{}{}:
	default:
	}
}

func (f *fakeFeed) end() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.state.Closed {
		f.state.Closed = true
		close(f.changed)
	}
}

// fakeExtension is st's Extension, attached to feed instead of the
// Network's own.
func fakeExtension(st *State, feed *fakeFeed) keywire.Extension {
	e := st.Extension()
	e.Attach = func(a keywire.Attachment) error { return st.attachFeed(a.Self, feed) }
	return e
}

// gateStore blocks the reads of one collection while armed, until let
// is closed: a load held in flight.
type gateStore struct {
	Store
	collection string
	armed      atomic.Bool
	entered    chan struct{}
	let        chan struct{}
}

func newGateStore(t *testing.T, collection string) *gateStore {
	return &gateStore{Store: memStore(t), collection: collection, entered: make(chan struct{}, 1), let: make(chan struct{})}
}

func (g *gateStore) ReadRows(ctx context.Context, c string, after uint64, limit, maxBytes int) (Page, error) {
	if c == g.collection && limit > 1 && g.armed.Load() {
		select {
		case g.entered <- struct{}{}:
		default:
		}
		select {
		case <-g.let:
		case <-ctx.Done():
			return Page{}, ctx.Err()
		}
	}
	return g.Store.ReadRows(ctx, c, after, limit, maxBytes)
}

// waitEntered waits for a load to reach the gate.
func (g *gateStore) waitEntered(t *testing.T) {
	t.Helper()
	select {
	case <-g.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("no load reached the store")
	}
}

// isOpen reports whether the State holds collection open.
func isOpen(s *State, collection string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.shared[collection].open
}

// storeRows is how many rows collection holds in s's store.
func storeRows(t *testing.T, s *State, collection string) int {
	t.Helper()
	p, err := s.store.ReadRows(context.Background(), collection, 0, 100, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	return len(p.Rows)
}

// seed writes rows into a store directly, as a previous run left them.
func seed(t *testing.T, store Store, collection string, ids ...string) {
	t.Helper()
	st, err := Open(t.Context(), Options{Store: store, Collections: []Collection{kvCol, secretCol}})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.attachFeed(keywire.Key{1}, newFakeFeed(keywire.RoleOwner)); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		put(t, st, collection, id, "v")
	}
	st.cancel()
	st.wg.Wait()
}

// attachWith opens a State over store with kv and secret, attached to
// feed, the attach run on its own goroutine; its error comes on the
// channel.
func attachWith(t *testing.T, store Store, feed *fakeFeed) (*State, chan error) {
	t.Helper()
	st := openState(t, Options{Store: store, Collections: []Collection{kvCol, secretCol}})
	done := make(chan error, 1)
	go func() { done <- st.attachFeed(keywire.Key{1}, feed) }()
	return st, done
}

func wait(t *testing.T, done chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("attach did not return")
		return nil
	}
}

// A demotion while attach loads an Owners collection throws that load
// away and discards it; the Admitted one stays.
func TestDemotionDuringLoadDiscardsLoad(t *testing.T) {
	store := newGateStore(t, "secret")
	seed(t, store, "secret", "s")
	seed(t, store, "kv", "k")
	store.armed.Store(true)
	feed := newFakeFeed(keywire.RoleOwner)
	st, done := attachWith(t, store, feed)
	store.waitEntered(t)
	feed.set(keywire.RoleMember)
	store.armed.Store(false)
	close(store.let)
	if err := wait(t, done); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Get(t.Context(), "secret", "s"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("secret after a demotion during its load: %v", err)
	}
	if n := storeRows(t, st, "secret"); n != 0 {
		t.Fatalf("the store kept %d secret rows", n)
	}
	if value(st, "kv", "k") != "v" {
		t.Fatal("the Admitted collection was lost")
	}
}

// Owner → member → owner during a load, coalesced into one signal, still
// discards: the replica opens again, empty.
func TestOwnerMemberOwnerDuringLoadDiscardsLoad(t *testing.T) {
	store := newGateStore(t, "secret")
	seed(t, store, "secret", "s")
	store.armed.Store(true)
	feed := newFakeFeed(keywire.RoleOwner)
	st, done := attachWith(t, store, feed)
	store.waitEntered(t)
	feed.set(keywire.RoleMember)
	feed.set(keywire.RoleOwner)
	store.armed.Store(false)
	close(store.let)
	if err := wait(t, done); err != nil {
		t.Fatal(err)
	}
	if !isOpen(st, "secret") {
		t.Fatal("secret not open for an owner")
	}
	if _, ok, err := st.Get(t.Context(), "secret", "s"); err != nil || ok {
		t.Fatalf("the pre-demotion row survived: %v %v", ok, err)
	}
}

// A promotion's load is revalidated: a demotion while it runs keeps the
// collection closed; the next promotion opens it.
func TestPromotionLoadRevalidated(t *testing.T) {
	store := newGateStore(t, "secret")
	feed := newFakeFeed(keywire.RoleMember)
	st, done := attachWith(t, store, feed)
	if err := wait(t, done); err != nil {
		t.Fatal(err)
	}
	if isOpen(st, "secret") {
		t.Fatal("secret open on a member")
	}
	store.armed.Store(true)
	feed.set(keywire.RoleOwner)
	store.waitEntered(t)
	feed.set(keywire.RoleMember)
	store.armed.Store(false)
	close(store.let)
	time.Sleep(50 * time.Millisecond)
	if isOpen(st, "secret") {
		t.Fatal("a load validated before a demotion opened")
	}
	feed.set(keywire.RoleOwner)
	waitFor(t, func() bool { return isOpen(st, "secret") })
	if !isOpen(st, "kv") {
		t.Fatal("kv closed")
	}
}

// A load still running when the State closes opens nothing.
func TestLoadAfterCloseDoesNotOpen(t *testing.T) {
	store := newGateStore(t, "secret")
	feed := newFakeFeed(keywire.RoleMember)
	st, done := attachWith(t, store, feed)
	if err := wait(t, done); err != nil {
		t.Fatal(err)
	}
	store.armed.Store(true)
	feed.set(keywire.RoleOwner)
	store.waitEntered(t)
	closed := make(chan error, 1)
	go func() { closed <- st.Close() }()
	waitFor(t, func() bool { return errors.Is(st.stopped(), ErrStopped) })
	store.armed.Store(false)
	close(store.let)
	if err := wait(t, closed); err != nil {
		t.Fatal(err)
	}
	if isOpen(st, "secret") {
		t.Fatal("a load opened after Close")
	}
}

// A load in flight when the feed ends opens nothing, though the
// generation did not change: the feed's Closed flag is read directly.
func TestLateLoadDoesNotReopenClosed(t *testing.T) {
	store := newGateStore(t, "secret")
	feed := newFakeFeed(keywire.RoleMember)
	st, done := attachWith(t, store, feed)
	if err := wait(t, done); err != nil {
		t.Fatal(err)
	}
	store.armed.Store(true)
	feed.set(keywire.RoleOwner)
	store.waitEntered(t)
	feed.end()
	store.armed.Store(false)
	close(store.let)
	waitFor(t, func() bool { return errors.Is(st.stopped(), ErrStopped) })
	if isOpen(st, "secret") || isOpen(st, "kv") {
		t.Fatal("a collection open after the feed ended")
	}
}

// A role change between the State reading its role and waiting for the
// next signal is not missed: the signal is kept, and owner → member →
// owner coalesced into it still discards.
func TestRoleChangeBetweenSnapshotAndWait(t *testing.T) {
	feed := newFakeFeed(keywire.RoleOwner)
	st, done := attachWith(t, memStore(t), feed)
	if err := wait(t, done); err != nil {
		t.Fatal(err)
	}
	put(t, st, "secret", "s", "1")
	feed.mu.Lock()
	// Both changes land before the State can look.
	s := &feed.state
	s.Generation++
	s.Role = keywire.RoleMember
	s.Generation++
	s.Role, s.OwnerSince = keywire.RoleOwner, s.Generation
	feed.mu.Unlock()
	feed.changed <- struct{}{}
	waitFor(t, func() bool {
		_, ok, err := st.Get(t.Context(), "secret", "s")
		return err == nil && !ok
	})
	if storeRows(t, st, "secret") != 0 {
		t.Fatal("the store kept the row")
	}
}

// An owner made a member keeps its Admitted collections and loses its
// Owners ones.
func TestOwnerMadeMemberKeepsAdmitted(t *testing.T) {
	feed := newFakeFeed(keywire.RoleOwner)
	st, done := attachWith(t, memStore(t), feed)
	if err := wait(t, done); err != nil {
		t.Fatal(err)
	}
	put(t, st, "secret", "s", "1")
	put(t, st, "kv", "k", "1")
	feed.set(keywire.RoleMember)
	waitFor(t, func() bool {
		_, _, err := st.Get(t.Context(), "secret", "s")
		return errors.Is(err, ErrForbidden)
	})
	if value(st, "kv", "k") != "1" {
		t.Fatal("kv lost")
	}
	if err := st.Update(t.Context(), func(tx Tx) error { return tx.Put("secret", "x", []byte("1")) }); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a member wrote an Owners collection: %v", err)
	}
	put(t, st, "kv", "k2", "1")
}

// holdStore holds a commit, after its transaction ran, while armed.
type holdStore struct {
	Store
	armed   atomic.Bool
	entered chan struct{}
	let     chan struct{}
}

func (h *holdStore) Update(ctx context.Context, fn func(StoreTx) error) error {
	return h.Store.Update(ctx, func(tx StoreTx) error {
		if err := fn(tx); err != nil {
			return err
		}
		if h.armed.Load() {
			h.entered <- struct{}{}
			<-h.let
		}
		return nil
	})
}

// A merge whose commit is in flight when the collection closes publishes
// nothing into it, and its rows go with the discard.
func TestInFlightMergeDoesNotRepublish(t *testing.T) {
	store := &holdStore{Store: memStore(t), entered: make(chan struct{}, 1), let: make(chan struct{})}
	feed := newFakeFeed(keywire.RoleOwner)
	st, done := attachWith(t, store, feed)
	if err := wait(t, done); err != nil {
		t.Fatal(err)
	}
	d := st.shared["secret"].decl
	store.armed.Store(true)
	merged := make(chan error, 1)
	go func() {
		merged <- st.merge(context.Background(), ownerLink{}, d, []stateshared.Entry{{ID: "m", Value: []byte("v"), TimeMs: uint64(time.Now().UnixMilli()), Writer: [32]byte{2}}})
	}()
	select {
	case <-store.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("no merge")
	}
	feed.set(keywire.RoleMember)
	waitFor(t, func() bool {
		_, _, err := st.Get(t.Context(), "secret", "m")
		return errors.Is(err, ErrForbidden)
	})
	store.armed.Store(false)
	close(store.let)
	if err := wait(t, merged); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return storeRows(t, st, "secret") == 0 })
	st.mu.Lock()
	x := st.shared["secret"].index
	st.mu.Unlock()
	if x != nil {
		t.Fatal("a closed collection holds an index")
	}
	feed.set(keywire.RoleOwner)
	waitFor(t, func() bool { return isOpen(st, "secret") })
	if _, ok, _ := st.Get(t.Context(), "secret", "m"); ok {
		t.Fatal("the in-flight merge was republished")
	}
}

// A Discard at the store's version cap fails ErrFull, which stops the
// State on a role loss.
func TestDiscardAtVersionCapFails(t *testing.T) {
	store := memStore(t)
	feed := newFakeFeed(keywire.RoleOwner)
	st, done := attachWith(t, store, feed)
	if err := wait(t, done); err != nil {
		t.Fatal(err)
	}
	put(t, st, "secret", "s", "1")
	ms := store.(*MemStore)
	ms.mu.Lock()
	ms.s.head = maxVersion
	ms.mu.Unlock()
	if err := store.Update(t.Context(), func(tx StoreTx) error { return tx.Discard("secret") }); !errors.Is(err, ErrFull) {
		t.Fatalf("Discard at the cap: %v", err)
	}
	feed.set(keywire.RoleMember)
	waitFor(t, func() bool { return errors.Is(st.stopped(), ErrStopped) })
	if _, _, err := st.Get(t.Context(), "secret", "s"); err == nil {
		t.Fatal("the replica is readable")
	}
}

// startFake runs a Network for kp with st attached to feed.
func (w *world) startFake(kp keywire.Keypair, st *State, feed *fakeFeed) *device {
	return w.startExts(kp, st, keywire.Config{}, fakeExtension(st, feed))
}

// A role check failing mid-exchange ends the exchange: the batches after
// it are refused, and what merged before goes with the discard.
func TestRoleLossMidExchange(t *testing.T) {
	w := newWorld(t)
	ak, bk := w.owner("A"), w.owner("B")
	feed := newFakeFeed(keywire.RoleOwner)
	as := openState(t, Options{Collections: []Collection{secretCol}, Debounce: time.Millisecond})
	a := w.startFake(ak, as, feed)
	b := w.start(bk, openState(t, Options{}))
	connect(t, b, a)
	now := uint64(time.Now().UnixMilli())
	e := func(id string) *statepb.SharedEntry {
		return &statepb.SharedEntry{Id: id, TimeMs: now, Writer: bk.Public[:], Value: []byte("v")}
	}
	x := raw(t, b, a, &statepb.Envelope{Version: 1, Body: &statepb.Envelope_SyncOpen{SyncOpen: emptySummary("secret")}})
	if env, _, err := x.r.Read(); err != nil || env.GetSyncSummary() == nil {
		t.Fatalf("summary %v %v", env, err)
	}
	if err := x.w.Write(&statepb.Envelope{Body: &statepb.Envelope_SyncBatch{SyncBatch: &statepb.SyncBatch{Collection: "secret", Entries: []*statepb.SharedEntry{e("a")}}}}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return value(as, "secret", "a") == "v" })
	feed.set(keywire.RoleMember)
	waitFor(t, func() bool { return !isOpen(as, "secret") })
	_ = x.w.Write(&statepb.Envelope{Body: &statepb.Envelope_SyncBatch{SyncBatch: &statepb.SyncBatch{Collection: "secret", Entries: []*statepb.SharedEntry{e("b")}}}})
	if code := resetCode(t, x); code != codeInvalid {
		t.Fatalf("reset %d", code)
	}
	waitFor(t, func() bool { return storeRows(t, as, "secret") == 0 })
}

// An opener refuses a batch that comes before the responder's summary.
func TestBatchBeforeSummaryRefused(t *testing.T) {
	w := newWorld(t)
	ak, mk := w.owner("A"), w.member("Phone")
	var codes = make(chan int, 4)
	// A responder that sends a batch first, then reads what the opener
	// does.
	answer := keywire.Extension{Service: DefaultService, Serve: func(c *keywire.Conn, st *keywire.Stream) {
		x := newConv(st, 1<<24, statewire.NewDecoder(statewire.Counts{PageEntries: 65536, MaxCollections: 1024}))
		if _, _, err := x.r.Read(); err != nil {
			return
		}
		now := uint64(time.Now().UnixMilli())
		_ = x.w.Write(&statepb.Envelope{Version: 1, Body: &statepb.Envelope_SyncBatch{SyncBatch: &statepb.SyncBatch{Collection: "kv",
			Entries: []*statepb.SharedEntry{{Id: "x", TimeMs: now, Writer: ak.Public[:], Value: []byte("v")}}}}})
		codes <- resetCode(t, x)
	}}
	a := w.startExts(ak, nil, keywire.Config{}, answer)
	ms := sharedState(t)
	m := w.start(mk, ms)
	connect(t, m, a)
	select {
	case code := <-codes:
		if code != codeInvalid {
			t.Fatalf("reset %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no exchange")
	}
	if value(ms, "kv", "x") != "" {
		t.Fatal("a batch before the summary merged")
	}
}

// Two owners sync every Interval with no change to push.
func TestOwnersSyncEveryInterval(t *testing.T) {
	w := newWorld(t)
	ak, bk := w.owner("A"), w.owner("B")
	as := openState(t, Options{Collections: []Collection{kvCol}, Debounce: time.Hour, Interval: time.Second})
	bs := openState(t, Options{Collections: []Collection{kvCol}, Debounce: time.Hour, Interval: time.Second})
	a, b := w.start(ak, as), w.start(bk, bs)
	put(t, as, "kv", "first", "1")
	// The interval's timers start at connect, so no tick comes sooner than
	// an Interval after this, however slow the connect.
	start := time.Now()
	connect(t, b, a)
	waitFor(t, func() bool { return value(bs, "kv", "first") == "1" })
	// The first exchange ran at connect; this write is pushed by nothing
	// but the interval, Debounce being an hour.
	put(t, as, "kv", "k", "1")
	waitFor(t, func() bool { return value(bs, "kv", "k") == "1" })
	if d := time.Since(start); d < time.Second {
		t.Fatalf("synced %v after connecting, not by the interval", d)
	}
}

// DiscardAtHeadResetsReader: a reader caught up exactly at the head when a
// role loss discards the collection gets a reset with no rows, and its
// cursor, given again once the role is back, resets too.
func TestDiscardAtHeadResetsReader(t *testing.T) {
	feed := newFakeFeed(keywire.RoleOwner)
	st, done := attachWith(t, memStore(t), feed)
	if err := wait(t, done); err != nil {
		t.Fatal(err)
	}
	put(t, st, "secret", "s", "1")
	sub, err := st.Watch(testCtx(t), "secret", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sub.Close() }()
	var at Cursor
	for {
		b, err := sub.Next(testCtx(t))
		if err != nil {
			t.Fatal(err)
		}
		at = b.Cursor
		if b.Synced {
			break
		}
	}
	feed.set(keywire.RoleMember)
	if b, err := sub.Next(testCtx(t)); err != nil || !b.Reset || len(b.Rows) != 0 {
		t.Fatalf("after the discard: %+v %v", b, err)
	}
	waitFor(t, func() bool { _, _, err := st.Get(t.Context(), "secret", "s"); return err != nil })
	feed.set(keywire.RoleOwner)
	waitFor(t, func() bool { return isOpen(st, "secret") })
	again, err := st.Watch(testCtx(t), "secret", &at)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = again.Close() }()
	b, err := again.Next(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if !b.Reset || len(b.Rows) != 0 {
		t.Fatalf("the old cursor at the old head: %+v", b)
	}
}
