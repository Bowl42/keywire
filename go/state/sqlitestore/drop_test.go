package sqlitestore

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/state"
)

var dropCols = []state.Collection{{Name: "item/", Prefix: true, Mode: state.Owned, Access: state.Members}}

func openDropState(t *testing.T, s *Store) *state.State {
	t.Helper()
	st, err := state.Open(t.Context(), state.Options{Store: s, Collections: dropCols})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// SQLiteDropUsage: Tx.Usage falls by the collection, its rows and its
// bytes in the Drop's own transaction, and a rollback restores all; the
// create and drop pattern then never fills a store of two collections.
func TestSQLiteDropUsage(t *testing.T) {
	db := openDB(t, filepath.Join(t.TempDir(), "state.db"))
	s := openStore(t, db, Limits{Collections: 2})
	st := openDropState(t, s)
	used := func(u Usage, rows, bytes, colls int64) {
		t.Helper()
		if u.Used != (Limits{Rows: rows, Bytes: bytes, Collections: colls}) {
			t.Fatalf("used %+v, want %d rows, %d bytes, %d collections", u.Used, rows, bytes, colls)
		}
	}
	if err := st.Update(t.Context(), func(tx state.Tx) error {
		for _, c := range []string{"item/1", "item/2"} {
			if err := tx.Put(c, "a", make([]byte, 9)); err != nil {
				return err
			}
			if err := tx.Put(c, "b", nil); err != nil {
				return err
			}
		}
		return tx.Delete("item/1", "b")
	}); err != nil {
		t.Fatal(err)
	}
	// item/1: a (10 bytes), a tombstone b (1); item/2: a (10), b (1).
	refused := errors.New("refused")
	if err := st.Update(t.Context(), func(tx state.Tx) error {
		used(usageIn(t, tx), 4, 22, 2)
		if err := tx.Drop("item/1"); err != nil {
			return err
		}
		used(usageIn(t, tx), 2, 11, 1)
		return refused
	}); !errors.Is(err, refused) {
		t.Fatal(err)
	}
	if u, err := s.Usage(t.Context()); err != nil {
		t.Fatal(err)
	} else {
		used(u, 4, 22, 2)
	}
	if p, _ := st.Read(t.Context(), "item/1", 0, 10, 100); len(p.Rows) != 2 {
		t.Fatalf("a rolled back Drop kept: %+v", p)
	}
	if err := st.Update(t.Context(), func(tx state.Tx) error {
		if err := tx.Drop("item/1"); err != nil {
			return err
		}
		// The place it left is taken again in the same transaction.
		if err := tx.Put("item/3", "a", nil); err != nil {
			return err
		}
		used(usageIn(t, tx), 3, 12, 2)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if u, err := s.Usage(t.Context()); err != nil {
		t.Fatal(err)
	} else {
		used(u, 3, 12, 2)
	}
	for i := range 20 {
		name := fmt.Sprint("item/x", i)
		if err := st.Update(t.Context(), func(tx state.Tx) error {
			if err := tx.Drop("item/3"); err != nil {
				return err
			}
			return tx.Put(name, "a", []byte("1"))
		}); err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
		if err := st.Update(t.Context(), func(tx state.Tx) error { return tx.Drop(name) }); err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
	}
	if u, err := s.Usage(t.Context()); err != nil {
		t.Fatal(err)
	} else {
		used(u, 2, 11, 1)
	}
	var n int
	if err := db.QueryRow("SELECT count(*) FROM keywire_state_colls").Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d collections held (%v)", n, err)
	}
}

// SQLiteDropFloorSurvivesReopen: a cursor from before a Drop resets after
// the store is reopened, also once the name is written again.
func TestSQLiteDropFloorSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	db := openDB(t, path)
	s := openStore(t, db, Limits{})
	st := openDropState(t, s)
	if err := st.Update(t.Context(), func(tx state.Tx) error { return tx.Put("item/1", "a", []byte("1")) }); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	w, err := st.Watch(ctx, "item/1", nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := w.Next(ctx)
	if err != nil || !b.Synced {
		t.Fatalf("first batch %+v %v", b, err)
	}
	_ = w.Close()
	at := b.Cursor
	if err := st.Update(t.Context(), func(tx state.Tx) error { return tx.Drop("item/1") }); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	_ = s.Close()
	again := openDropState(t, openStore(t, db, Limits{}))
	if err := again.Update(t.Context(), func(tx state.Tx) error { return tx.Put("item/1", "b", []byte("2")) }); err != nil {
		t.Fatal(err)
	}
	w, err = again.Watch(ctx, "item/1", &at)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	b, err = w.Next(ctx)
	if err != nil || !b.Reset || len(b.Rows) != 1 || b.Rows[0].ID != "b" {
		t.Fatalf("the old cursor after reopening: %+v %v", b, err)
	}
}
