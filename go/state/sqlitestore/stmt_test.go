package sqlitestore

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/openvandra/keywire/go/state"
)

// noOpenStmts fails t if any Update left a statement it prepared open.
func noOpenStmts(t *testing.T) {
	t.Helper()
	if n := openStmts.Load(); n != 0 {
		t.Fatalf("%d prepared statements left open", n)
	}
}

// An Update prepares each statement it runs once, however many times it
// runs it, and closes them all on every way it ends: committed, rolled
// back by an error, cut short by its context, and indeterminate.
func TestUpdateClosesItsStatements(t *testing.T) {
	s, _ := newStore(t)
	put := func(tx state.StoreTx) error {
		for i := range 50 {
			if _, err := tx.Put("c", state.Row{ID: fmt.Sprint(i), Data: []byte("x")}); err != nil {
				return err
			}
			if _, ok, err := tx.Get("c", fmt.Sprint(i)); err != nil || !ok {
				return fmt.Errorf("get %d: %v %v", i, ok, err)
			}
		}
		if _, ok, err := tx.Get("c", "missing"); err != nil || ok {
			return fmt.Errorf("get missing: %v %v", ok, err)
		}
		// 50 Puts and 51 Gets prepare a handful of statements, not one
		// per call.
		if n := openStmts.Load(); n == 0 || n > 16 {
			return fmt.Errorf("%d statements prepared", n)
		}
		return nil
	}
	if err := s.Update(t.Context(), put); err != nil {
		t.Fatal(err)
	}
	noOpenStmts(t)

	boom := errors.New("boom")
	if err := s.Update(t.Context(), func(tx state.StoreTx) error {
		if err := put(tx); err != nil {
			return err
		}
		return boom
	}); !errors.Is(err, boom) {
		t.Fatalf("rolled back: %v", err)
	}
	noOpenStmts(t)

	ctx, cancel := context.WithCancel(t.Context())
	err := s.Update(ctx, func(tx state.StoreTx) error {
		if _, ok, err := tx.Get("c", "1"); err != nil || !ok {
			return fmt.Errorf("get: %v %v", ok, err)
		}
		cancel()
		_, _, err := tx.Get("c", "2")
		return err
	})
	if err == nil {
		t.Fatal("an Update whose context ended succeeded")
	}
	noOpenStmts(t)

	failCommit(s)
	if err := s.Update(t.Context(), put); !errors.Is(err, state.ErrIndeterminate) {
		t.Fatalf("failed commit: %v", err)
	}
	noOpenStmts(t)
}

// An application's own statements on the Update's connection run between
// the store's prepared ones, and the Update still commits.
func TestNativeBetweenPreparedStatements(t *testing.T) {
	s, db := newStore(t)
	if _, err := db.ExecContext(t.Context(), appTable); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(t.Context(), func(tx state.StoreTx) error {
		ntx := tx.(state.NativeStoreTx).Native().(*Tx)
		for i := range 20 {
			if _, err := tx.Put("c", state.Row{ID: fmt.Sprint(i)}); err != nil {
				return err
			}
			if _, err := ntx.ExecContext(t.Context(), "INSERT INTO app_records (k, v) VALUES (?, ?)", fmt.Sprint(i), "v"); err != nil {
				return err
			}
			if _, ok, err := tx.Get("c", fmt.Sprint(i)); err != nil || !ok {
				return fmt.Errorf("get %d: %v %v", i, ok, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.QueryRowContext(t.Context(), "SELECT count(*) FROM app_records").Scan(&n); err != nil || n != 20 {
		t.Fatalf("app records: %d %v", n, err)
	}
	noOpenStmts(t)
}

// Concurrent Updates each prepare on their own connection and leave
// nothing open.
func TestConcurrentUpdatesCloseTheirStatements(t *testing.T) {
	s, _ := newStore(t)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for w := range 8 {
		wg.Go(func() {
			for i := range 10 {
				err := s.Update(t.Context(), func(tx state.StoreTx) error {
					id := fmt.Sprintf("%d-%d", w, i)
					if _, err := tx.Put("c", state.Row{ID: id}); err != nil {
						return err
					}
					_, _, err := tx.Get("c", id)
					if i%3 == 0 {
						return errors.New("rolled back")
					}
					return err
				})
				if err != nil && err.Error() != "rolled back" {
					errs <- err
					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	noOpenStmts(t)
}
