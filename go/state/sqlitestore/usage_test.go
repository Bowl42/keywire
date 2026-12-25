package sqlitestore

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/state"
)

// usageIn reads the native handle's usage inside a State's update.
func usageIn(t *testing.T, tx state.Tx) Usage {
	t.Helper()
	h, ok := state.NativeTx[*Tx](tx)
	if !ok {
		t.Fatal("no native handle")
	}
	u, err := h.Usage()
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestUsageCountsTheTransactionsOwnWrites(t *testing.T) {
	db := openDB(t, filepath.Join(t.TempDir(), "state.db"))
	s := openStore(t, db, Limits{Rows: 4, Bytes: 1024, Collections: 2})
	st, err := state.Open(t.Context(), state.Options{Store: s, Collections: []state.Collection{
		{Name: "a", Mode: state.Owned, Access: state.Members},
		{Name: "b", Mode: state.Owned, Access: state.Members},
		{Name: "c", Mode: state.Owned, Access: state.Members},
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	want := func(u Usage, rows, bytes, colls int64) {
		t.Helper()
		if u.Used != (Limits{Rows: rows, Bytes: bytes, Collections: colls}) {
			t.Fatalf("used %+v, want %d rows, %d bytes, %d collections", u.Used, rows, bytes, colls)
		}
		if u.Limits != (Limits{Rows: 4, Bytes: 1024, Collections: 2}) {
			t.Fatalf("limits %+v", u.Limits)
		}
		if l := u.Left(); l != (Limits{Rows: 4 - rows, Bytes: 1024 - bytes, Collections: 2 - colls}) {
			t.Fatalf("left %+v", l)
		}
	}
	// Own writes count at once; a tombstone is a row, of its id's bytes.
	if err := st.Update(t.Context(), func(tx state.Tx) error {
		want(usageIn(t, tx), 0, 0, 0)
		if err := tx.Put("a", "x", make([]byte, 99)); err != nil {
			return err
		}
		want(usageIn(t, tx), 1, 100, 1)
		if err := tx.Delete("a", "x"); err != nil {
			return err
		}
		want(usageIn(t, tx), 1, 1, 1)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if u, err := s.Usage(t.Context()); err != nil || u.Used != (Limits{Rows: 1, Bytes: 1, Collections: 1}) {
		t.Fatalf("committed %+v %v", u, err)
	}
	// A rollback takes the counts back down.
	refused := errors.New("refused")
	if err := st.Update(t.Context(), func(tx state.Tx) error {
		if err := tx.Put("a", "y", make([]byte, 9)); err != nil {
			return err
		}
		want(usageIn(t, tx), 2, 11, 1)
		return refused
	}); !errors.Is(err, refused) {
		t.Fatal(err)
	}
	if err := st.Update(t.Context(), func(tx state.Tx) error {
		want(usageIn(t, tx), 1, 1, 1)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Collections run out first: a second fits, a third is refused while
	// rows and bytes are left.
	if err := st.Update(t.Context(), func(tx state.Tx) error {
		if err := tx.Put("b", "z", nil); err != nil {
			return err
		}
		u := usageIn(t, tx)
		want(u, 2, 2, 2)
		if u.Left().Collections != 0 || u.Left().Rows == 0 {
			t.Fatalf("left %+v", u.Left())
		}
		if err := tx.Put("c", "w", nil); !errors.Is(err, state.ErrFull) {
			t.Fatalf("a third collection: %v", err)
		}
		want(usageIn(t, tx), 2, 2, 2)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Right at the limit: what is left fits exactly, one more does not.
	if err := st.Update(t.Context(), func(tx state.Tx) error {
		if err := tx.Put("a", "p", make([]byte, 0)); err != nil {
			return err
		}
		left := usageIn(t, tx).Left()
		if left.Rows != 1 {
			t.Fatalf("left %+v", left)
		}
		// The last row takes every byte left.
		if err := tx.Put("b", "q", make([]byte, left.Bytes-1)); err != nil {
			return err
		}
		u := usageIn(t, tx)
		want(u, 4, 1024, 2)
		if err := tx.Put("b", "q", make([]byte, left.Bytes)); !errors.Is(err, state.ErrFull) {
			t.Fatalf("a byte past the limit: %v", err)
		}
		if err := tx.Put("a", "r", nil); !errors.Is(err, state.ErrFull) {
			t.Fatalf("a row past the limit: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestUsageInAStoreUpdate(t *testing.T) {
	s, _ := newStore(t)
	if err := s.Update(t.Context(), func(st state.StoreTx) error {
		h := st.(state.NativeStoreTx).Native().(*Tx)
		if _, err := st.Put("c", state.Row{ID: "a", Data: []byte("bc")}); err != nil {
			return err
		}
		u, err := h.Usage()
		if err != nil || u.Used != (Limits{Rows: 1, Bytes: 3, Collections: 1}) || u.Limits != DefaultLimits() {
			t.Fatalf("%+v %v", u, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestUsageAfterTheTransactionIsRefused(t *testing.T) {
	s, _ := newStore(t)
	var kept *Tx
	if err := s.Update(t.Context(), func(st state.StoreTx) error {
		kept = st.(state.NativeStoreTx).Native().(*Tx)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := kept.Usage(); !errors.Is(err, state.ErrTxDone) {
		t.Fatalf("after the transaction: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Usage(t.Context()); err == nil {
		t.Fatal("a closed store told its usage")
	}
}

func TestCommittedUsageWaitsForNoUpdate(t *testing.T) {
	s, _ := newStore(t)
	if err := s.Update(t.Context(), func(st state.StoreTx) error {
		_, err := st.Put("c", state.Row{ID: "a"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	inside, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.Update(t.Context(), func(st state.StoreTx) error {
			if _, err := st.Put("c", state.Row{ID: "b"}); err != nil {
				return err
			}
			close(inside)
			<-release
			return nil
		})
	}()
	<-inside
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	u, err := s.Usage(ctx)
	close(release)
	if err != nil || u.Used.Rows != 1 {
		t.Fatalf("while an Update runs: %+v %v", u, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
