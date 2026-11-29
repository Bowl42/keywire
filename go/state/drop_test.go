package state

import (
	"errors"
	"fmt"
	"testing"
)

var dropCols = []Collection{
	{Name: "item/", Prefix: true, Mode: Owned, Access: Members},
	{Name: "live/", Prefix: true, Mode: Owned, Access: Members, Storage: Live},
	kvCol,
}

func drop(t *testing.T, s *State, collection string) {
	t.Helper()
	if err := s.Update(t.Context(), func(tx Tx) error { return tx.Drop(collection) }); err != nil {
		t.Fatal(err)
	}
}

// synced reads w until a synced batch and returns its cursor.
func synced(t *testing.T, w *Subscription) Cursor {
	t.Helper()
	for {
		if b := next(t, w); b.Synced {
			return b.Cursor
		}
	}
}

// DropReleasesCollections: collections created per object under a
// prefix, with names never reused, and dropped, never fill a store that
// holds two at most; rows and bytes go with them.
func TestDropReleasesCollections(t *testing.T) {
	ms, _ := NewMemStore(MemLimits{Collections: 2})
	st := openState(t, Options{Store: ms, Collections: dropCols})
	for i := range 50 {
		for _, prefix := range []string{"item/", "live/"} {
			name := fmt.Sprint(prefix, i)
			put(t, st, name, "a", "1", "b", "2")
			del(t, st, name, "b")
			drop(t, st, name)
		}
	}
	ms.mu.RLock()
	n, rows, size := len(ms.s.colls), ms.s.rows, ms.s.bytes
	ms.mu.RUnlock()
	if n != 0 || rows != 0 || size != 0 {
		t.Fatalf("the store holds %d collections, %d rows, %d bytes", n, rows, size)
	}
	st.live.mu.RLock()
	n, rows, size = len(st.live.s.colls), st.live.s.rows, st.live.s.bytes
	st.live.mu.RUnlock()
	if n != 0 || rows != 0 || size != 0 {
		t.Fatalf("the live store holds %d collections, %d rows, %d bytes", n, rows, size)
	}
	// Within the limit, the two are there to take again.
	put(t, st, "item/x", "a", "1")
	put(t, st, "item/y", "a", "1")
}

// DropResetsOldCursors: a cursor taken before a Drop, even exactly at the
// head, resets to no rows, also once the name is written again; the reset
// carries only the rows written since.
func TestDropResetsOldCursors(t *testing.T) {
	for _, name := range []string{"item/1", "live/1"} {
		t.Run(name, func(t *testing.T) {
			st := openState(t, Options{Collections: dropCols})
			put(t, st, name, "a", "1", "b", "2")
			w, err := st.Watch(testCtx(t), name, nil)
			if err != nil {
				t.Fatal(err)
			}
			at := synced(t, w)
			_ = w.Close()
			// A cursor on a collection never written, taken before too.
			never := Cursor{Epoch: at.Epoch, Seq: at.Seq}
			drop(t, st, name)
			resume := func(name string, c Cursor) Batch {
				t.Helper()
				w, err := st.Watch(testCtx(t), name, &c)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = w.Close() }()
				return next(t, w)
			}
			if b := resume(name, at); !b.Reset || len(b.Rows) != 0 || !b.Synced {
				t.Fatalf("the old cursor after the drop: %+v", b)
			}
			if b := resume(name[:len(name)-1]+"2", never); !b.Reset || len(b.Rows) != 0 {
				t.Fatalf("an old cursor on a collection never written: %+v", b)
			}
			put(t, st, name, "c", "3")
			if b := resume(name, at); !b.Reset || rowsOf(b) != "c=3" {
				t.Fatalf("the old cursor once the name is written again: %+v", b)
			}
			// A cursor taken after the drop resumes.
			w, _ = st.Watch(testCtx(t), name, nil)
			now := synced(t, w)
			_ = w.Close()
			put(t, st, name, "d", "4")
			if b := resume(name, now); b.Reset || rowsOf(b) != "d=4" {
				t.Fatalf("a cursor from after the drop: %+v", b)
			}
		})
	}
}

// DropWakesWatchers: an open watcher is woken, sees a reset with no rows,
// and follows the collection when it is written again.
func TestDropWakesWatchers(t *testing.T) {
	for _, name := range []string{"item/1", "live/1"} {
		t.Run(name, func(t *testing.T) {
			st := openState(t, Options{Collections: dropCols})
			put(t, st, name, "a", "1")
			w, err := st.Watch(testCtx(t), name, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = w.Close() }()
			synced(t, w)
			drop(t, st, name)
			if b := next(t, w); !b.Reset || len(b.Rows) != 0 || !b.Synced {
				t.Fatalf("after the drop: %+v", b)
			}
			put(t, st, name, "b", "2")
			if b := next(t, w); b.Reset || rowsOf(b) != "b=2" {
				t.Fatalf("written again: %+v", b)
			}
		})
	}
}

// DropRefusesShared: a shared collection is refused, an undeclared one
// not found.
func TestDropRefusesShared(t *testing.T) {
	st := openState(t, Options{Collections: dropCols})
	if err := st.Update(t.Context(), func(tx Tx) error { return tx.Drop("kv") }); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a shared collection: %v", err)
	}
	if err := st.Update(t.Context(), func(tx Tx) error { return tx.Drop("nothing") }); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an undeclared collection: %v", err)
	}
}

// DropOfNothingTakesNoVersion: a Drop of a collection not held, never
// written or dropped already, consumes no version.
func TestDropOfNothingTakesNoVersion(t *testing.T) {
	for _, name := range []string{"item/1", "live/1"} {
		t.Run(name, func(t *testing.T) {
			st := openState(t, Options{Collections: dropCols})
			put(t, st, name[:len(name)-1]+"0", "a", "1")
			head := func() uint64 {
				p, err := st.Read(t.Context(), name, 0, 1, 1)
				if err != nil {
					t.Fatal(err)
				}
				return p.Head
			}
			before := head()
			drop(t, st, name)
			if h := head(); h != before {
				t.Fatalf("a Drop of a collection never written: head %d, was %d", h, before)
			}
			put(t, st, name, "a", "1")
			drop(t, st, name)
			before = head()
			drop(t, st, name)
			if h := head(); h != before {
				t.Fatalf("a second Drop: head %d, was %d", h, before)
			}
		})
	}
}

// DropInTransaction: rows written before a Drop in its update are gone,
// rows after it kept; a failed update keeps the collection.
func TestDropInTransaction(t *testing.T) {
	st := openState(t, Options{Collections: dropCols})
	put(t, st, "item/1", "x", "0")
	refused := errors.New("refused")
	if err := st.Update(t.Context(), func(tx Tx) error {
		if err := tx.Drop("item/1"); err != nil {
			return err
		}
		return refused
	}); !errors.Is(err, refused) {
		t.Fatal(err)
	}
	if p, _ := st.Read(t.Context(), "item/1", 0, 10, 100); len(p.Rows) != 1 {
		t.Fatalf("a failed Drop kept: %+v", p)
	}
	if err := st.Update(t.Context(), func(tx Tx) error {
		if err := tx.Delete("item/1", "x"); err != nil {
			return err
		}
		if err := tx.Put("item/1", "a", []byte("1")); err != nil {
			return err
		}
		if err := tx.Drop("item/1"); err != nil {
			return err
		}
		if _, ok, _ := tx.Get("item/1", "a"); ok {
			t.Error("a dropped row read in its update")
		}
		if err := tx.Put("item/1", "b", []byte("2")); err != nil {
			return err
		}
		return tx.Delete("item/1", "c")
	}); err != nil {
		t.Fatal(err)
	}
	p, _ := st.Read(t.Context(), "item/1", 0, 10, 100)
	if len(p.Rows) != 1 || p.Rows[0].ID != "b" || p.Floor != p.Head-1 {
		t.Fatalf("after the update: %+v", p)
	}
}

// DropAtVersionCapFails: a Drop at the store's version cap fails ErrFull.
func TestDropAtVersionCapFails(t *testing.T) {
	ms, _ := NewMemStore(MemLimits{})
	st := openState(t, Options{Store: ms, Collections: dropCols})
	put(t, st, "item/1", "a", "1")
	ms.mu.Lock()
	ms.s.head = maxVersion
	ms.mu.Unlock()
	if err := st.Update(t.Context(), func(tx Tx) error { return tx.Drop("item/1") }); !errors.Is(err, ErrFull) {
		t.Fatalf("Drop at the cap: %v", err)
	}
	if p, _ := st.Read(t.Context(), "item/1", 0, 10, 100); len(p.Rows) != 1 {
		t.Fatalf("a failed Drop kept: %+v", p)
	}
}

// DropCountsTowardTxBudget: each Drop, even of a collection the store
// does not hold, takes one row and its name from the transaction's
// budget, so a transaction dropping names without end fails ErrFull
// rather than growing; the rows it removes take none.
func TestDropCountsTowardTxBudget(t *testing.T) {
	st := openState(t, Options{Collections: dropCols, Limits: Limits{TxRows: 4, TxBytes: 1024}})
	put(t, st, "item/big", "a", "1", "b", "2", "c", "3", "d", "4")
	err := st.Update(t.Context(), func(tx Tx) error {
		if err := tx.Drop("item/big"); err != nil {
			return fmt.Errorf("dropping four rows within a four-row budget: %w", err)
		}
		for i := range 3 {
			if err := tx.Drop(fmt.Sprint("item/none", i)); err != nil {
				return err
			}
		}
		return tx.Drop("item/none3")
	})
	if !errors.Is(err, ErrFull) {
		t.Fatalf("a fifth Drop in a four-row transaction: %v, want ErrFull", err)
	}
}
