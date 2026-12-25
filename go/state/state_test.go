package state

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

var liveCols = []Collection{{Name: "durable", Mode: Owned, Access: Members}, {Name: "live/", Prefix: true, Mode: Owned, Access: Members, Storage: Live}}

func TestLiveRoutedByStorage(t *testing.T) {
	store := memStore(t)
	st := openState(t, Options{Store: store, Collections: liveCols})
	put(t, st, "durable", "a", "1")
	put(t, st, "live/x", "b", "2")
	if p, _ := store.ReadRows(t.Context(), "live/x", 0, 10, 100); len(p.Rows) != 0 {
		t.Fatal("a live row reached the store")
	}
	if p, _ := store.ReadRows(t.Context(), "durable", 0, 10, 100); len(p.Rows) != 1 {
		t.Fatal("a durable row missed the store")
	}
	if r, ok, err := st.Get(t.Context(), "live/x", "b"); err != nil || !ok || string(r.Data) != "2" {
		t.Fatalf("live get: %+v %v %v", r, ok, err)
	}
	if r, ok, err := st.Get(t.Context(), "durable", "a"); err != nil || !ok || string(r.Data) != "1" {
		t.Fatalf("durable get: %+v %v %v", r, ok, err)
	}
	if _, err := st.Read(t.Context(), "nothing", 0, 1, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an undeclared collection: %v", err)
	}
}

// LiveNeverPersisted: a State opened again over the same store has no
// live rows, and a new live epoch.
func TestLiveNeverPersisted(t *testing.T) {
	ms := memStore(t)
	st := openState(t, Options{Store: ms, Collections: liveCols})
	put(t, st, "live/x", "b", "2")
	before, _ := st.Read(t.Context(), "live/x", 0, 10, 100)
	_ = st.Close()
	again := openState(t, Options{Store: ms, Collections: liveCols})
	p, _ := again.Read(t.Context(), "live/x", 0, 10, 100)
	if len(p.Rows) != 0 || p.Epoch == before.Epoch {
		t.Fatalf("after reopening: %+v", p)
	}
}

func TestFailedPersistentCommitDiscardsLive(t *testing.T) {
	fs := &switchStore{Store: memStore(t)}
	st := openState(t, Options{Store: fs, Collections: liveCols})
	fs.mode.Store(1)
	err := st.Update(t.Context(), func(tx Tx) error {
		if err := tx.Put("live/x", "a", []byte("1")); err != nil {
			return err
		}
		return tx.Put("durable", "a", []byte("1"))
	})
	if err == nil {
		t.Fatal("the update succeeded")
	}
	if p, _ := st.Read(t.Context(), "live/x", 0, 10, 100); len(p.Rows) != 0 {
		t.Fatal("a live write was published")
	}
}

func TestLiveLimitsFailTheUpdate(t *testing.T) {
	st := openState(t, Options{Collections: liveCols, Limits: Limits{LiveRows: 2}})
	err := st.Update(t.Context(), func(tx Tx) error {
		for _, id := range []string{"a", "b", "c"} {
			if err := tx.Put("live/x", id, nil); err != nil {
				return err
			}
		}
		return nil
	})
	if !errors.Is(err, ErrFull) {
		t.Fatalf("got %v", err)
	}
	if p, _ := st.Read(t.Context(), "live/x", 0, 10, 100); len(p.Rows) != 0 {
		t.Fatal("part of the update was kept")
	}
}

// CrashKeepsOutcomeLosesLive: a command's outcome survives reopening, its
// live effects do not.
func TestCrashKeepsOutcomeLosesLive(t *testing.T) {
	store := memStore(t)
	st := openState(t, Options{Store: store, Collections: liveCols})
	must(st.Handle("go", func(_ context.Context, c Call) error { return c.Tx.Put("live/x", "a", []byte("1")) }, Members))
	if _, err := st.command(t.Context(), peerOf(1), Members, [16]byte{1}, "go", nil); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	again := openState(t, Options{Store: store, Collections: liveCols})
	calls := 0
	must(again.Handle("go", func(context.Context, Call) error { calls++; return nil }, Members))
	if _, err := again.command(t.Context(), peerOf(1), Members, [16]byte{1}, "go", nil); err != nil || calls != 0 {
		t.Fatalf("replayed: %v, %d calls", err, calls)
	}
	if p, _ := again.Read(t.Context(), "live/x", 0, 10, 100); len(p.Rows) != 0 {
		t.Fatal("a live row survived")
	}
}

// NotifiedOnlyAfterLivePublish: a watcher woken by an update touching both
// classes reads both halves.
func TestNotifiedOnlyAfterLivePublish(t *testing.T) {
	st := openState(t, Options{Collections: liveCols})
	w, _ := st.Watch(testCtx(t), "durable", nil)
	next(t, w)
	done := make(chan error, 1)
	go func() {
		b, err := w.Next(testCtx(t))
		if err == nil && len(b.Rows) == 1 {
			if _, ok, _ := st.Get(t.Context(), "live/x", "a"); !ok {
				err = errors.New("woken before the live half was published")
			}
		}
		done <- err
	}()
	if err := st.Update(t.Context(), func(tx Tx) error {
		if err := tx.Put("durable", "a", []byte("1")); err != nil {
			return err
		}
		return tx.Put("live/x", "a", []byte("1"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestTxStagingBounded(t *testing.T) {
	st := openState(t, Options{Collections: liveCols, Limits: Limits{TxRows: 2, TxBytes: 1024}})
	err := st.Update(t.Context(), func(tx Tx) error {
		for _, id := range []string{"a", "b", "c"} {
			if err := tx.Put("durable", id, nil); err != nil {
				return err
			}
		}
		return nil
	})
	if !errors.Is(err, ErrFull) {
		t.Fatalf("rows: %v", err)
	}
	err = st.Update(t.Context(), func(tx Tx) error { return tx.Put("durable", "a", make([]byte, 1024)) })
	if !errors.Is(err, ErrFull) {
		t.Fatalf("bytes: %v", err)
	}
}

// Every concrete collection under a prefix counts toward the store's
// limits.
func TestPrefixCollectionsBoundedByStore(t *testing.T) {
	store, _ := NewMemStore(MemLimits{Collections: 2})
	st := openState(t, Options{Store: store, Collections: []Collection{{Name: "item/", Prefix: true, Mode: Owned, Access: Members}}})
	put(t, st, "item/1", "a", "1")
	put(t, st, "item/2", "a", "1")
	err := st.Update(t.Context(), func(tx Tx) error { return tx.Put("item/3", "a", []byte("1")) })
	if !errors.Is(err, ErrFull) {
		t.Fatalf("got %v", err)
	}
}

// A Tx copies what it is given, and refuses use after its update.
func TestTxCopiesAndEnds(t *testing.T) {
	st := openState(t, Options{Collections: liveCols})
	data := []byte("abc")
	var kept Tx
	if err := st.Update(t.Context(), func(tx Tx) error { kept = tx; return tx.Put("durable", "a", data) }); err != nil {
		t.Fatal(err)
	}
	data[0] = 'x'
	if r, _, _ := st.Get(t.Context(), "durable", "a"); string(r.Data) != "abc" {
		t.Fatalf("data %q", r.Data)
	}
	if err := kept.Put("durable", "b", nil); !errors.Is(err, errTxEnded) {
		t.Fatalf("a Tx after its update: %v", err)
	}
}

// indeterminateStore fails its next commit as indeterminate.
type indeterminateStore struct{ Store }

func (s *indeterminateStore) Update(ctx context.Context, fn func(StoreTx) error) error {
	if err := s.Store.Update(ctx, fn); err != nil {
		return err
	}
	return ErrIndeterminate
}

func TestIndeterminateStopsState(t *testing.T) {
	store := memStore(t)
	is := &indeterminateStore{Store: store}
	st, err := Open(t.Context(), Options{Store: store, Collections: liveCols})
	if err != nil {
		t.Fatal(err)
	}
	st.store = is
	w, _ := st.Watch(testCtx(t), "durable", nil)
	next(t, w)
	err = st.Update(t.Context(), func(tx Tx) error {
		if err := tx.Put("live/x", "a", []byte("1")); err != nil {
			return err
		}
		return tx.Put("durable", "a", []byte("1"))
	})
	if !errors.Is(err, ErrIndeterminate) {
		t.Fatalf("update: %v", err)
	}
	if _, err := w.Next(testCtx(t)); !errors.Is(err, ErrStopped) {
		t.Fatalf("a watcher: %v", err)
	}
	if err := st.Update(t.Context(), func(Tx) error { return nil }); !errors.Is(err, ErrStopped) {
		t.Fatalf("an update after: %v", err)
	}
	st.store = store
	if p := st.live.read("live/x", 0, 10, 100); len(p.Rows) != 0 {
		t.Fatal("the live half was published")
	}
	_ = st.Close()
	// Reopened, it reads what the store holds.
	again := openState(t, Options{Store: store, Collections: liveCols})
	if _, ok, _ := again.Get(t.Context(), "durable", "a"); !ok {
		t.Fatal("the committed row is not read")
	}
}

func TestOpenRefusesBadOptions(t *testing.T) {
	for why, o := range map[string]Options{
		"no store":                 {Collections: []Collection{owned}},
		"a core service":           {Service: 3},
		"no mode":                  {Collections: []Collection{{Name: "a"}}},
		"a name twice":             {Collections: []Collection{owned, owned}},
		"a shared prefix":          {Collections: []Collection{{Name: "a", Mode: Shared, Prefix: true}}},
		"a shared name under one":  {Collections: []Collection{{Name: "a/", Mode: Owned, Access: Members, Prefix: true}, {Name: "a/b", Mode: Shared}}},
		"a view with no peers":     {Collections: []Collection{{Name: "a", Mode: Owned, Access: NoPeers, View: &peerSource{}}}},
		"a view on shared":         {Collections: []Collection{{Name: "a", Mode: Shared, View: &peerSource{}}}},
		"shared limits on owned":   {Collections: []Collection{{Name: "a", Mode: Owned, Access: Members, Shared: SharedLimits{MaxID: 1}}}},
		"a shared id past MaxName": {Collections: []Collection{{Name: "a", Mode: Shared, Shared: SharedLimits{MaxID: 300}}}},
		"too many shared":          {Limits: Limits{MaxCollections: 1}, Collections: []Collection{{Name: "a", Mode: Shared}, {Name: "b", Mode: Shared}}},
		"a negative limit":         {Limits: Limits{PageEntries: -1}},
		"an age under an hour":     {Limits: Limits{OutcomeAge: time.Minute}},
		"a debounce of a day":      {Debounce: 24 * time.Hour},
	} {
		if o.Store == nil && why != "no store" {
			o.Store = memStore(t)
		}
		if _, err := Open(t.Context(), o); err == nil {
			t.Errorf("%s: opened", why)
		}
	}
}

// Registering ends once the extension is made.
func TestRegistrationsFreeze(t *testing.T) {
	st := openState(t, Options{Collections: []Collection{owned}})
	must(st.Handle("a", func(context.Context, Call) error { return nil }, Members))
	if err := st.Handle("a", func(context.Context, Call) error { return nil }, 0); err == nil {
		t.Fatal("a name registered twice")
	}
	if err := st.HandleLogs("x", badLogs{}, 0); err == nil {
		t.Fatal("logs without Access taken")
	}
	_ = st.Extension()
	if err := st.Handle("b", func(context.Context, Call) error { return nil }, 0); !errors.Is(err, errFrozen) {
		t.Fatalf("after the extension: %v", err)
	}
}

// An application that does not open a State runs nothing of it.
func TestUnusedStateStartsNothing(t *testing.T) {
	before := runtime.NumGoroutine()
	st, err := Open(t.Context(), Options{Store: memStore(t), Collections: []Collection{owned, {Name: "kv", Mode: Shared}}})
	if err != nil {
		t.Fatal(err)
	}
	if runtime.NumGoroutine() != before {
		t.Fatal("Open started a goroutine")
	}
	_ = st.Close()
}

func peerOf(n byte) keywire.Peer { return keywire.Peer{Key: keywire.Key{n}, Role: keywire.RoleMember} }
