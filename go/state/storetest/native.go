package storetest

import (
	"errors"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/state"
)

// Probe writes and reads one application record through a store's native
// transaction, for RunNative. Records are strings under string keys, in a
// table or space of the probe's own.
type Probe interface {
	// Write writes key's record through native, a handle from
	// state.NativeStoreTx.Native.
	Write(native any, key, value string) error
	// Read reads key's record through native.
	Read(native any, key string) (string, bool, error)
	// ReadCommitted reads key's committed record outside any Update.
	ReadCommitted(s state.Store, key string) (string, bool, error)
}

// RunNative checks a store whose transactions are state.NativeStoreTx: what
// is written through the native handle commits or rolls back with the
// rows, and the handle ends with its Update (spec/state.md, 4.2). open is
// as for Run.
func RunNative(t *testing.T, open func(t *testing.T, reopen bool) state.Store, probe Probe) {
	for _, c := range []struct {
		name string
		f    func(*testing.T, func(*testing.T, bool) state.Store, Probe)
	}{
		{"NativeCommitsWithRows", nativeCommitsWithRows},
		{"NativeRollsBackWithFn", nativeRollsBackWithFn},
		{"NativeSeesOwnWrites", nativeSeesOwnWrites},
		{"NativeEndsWithUpdate", nativeEndsWithUpdate},
		{"NativeNotInReadRows", nativeNotInReadRows},
	} {
		t.Run(c.name, func(t *testing.T) { c.f(t, open, probe) })
	}
}

// native is tx's native handle, failing the test if it has none.
func native(t *testing.T, tx state.StoreTx) state.NativeStoreTx {
	t.Helper()
	n, ok := tx.(state.NativeStoreTx)
	if !ok || n.Native() == nil {
		t.Fatal("the store's transaction has no native handle")
	}
	return n
}

func committed(t *testing.T, s state.Store, p Probe, key string) (string, bool) {
	t.Helper()
	v, ok, err := p.ReadCommitted(s, key)
	if err != nil {
		t.Fatal(err)
	}
	return v, ok
}

func nativeCommitsWithRows(t *testing.T, open func(*testing.T, bool) state.Store, p Probe) {
	s := mustOpen(t, open)
	update(t, s, func(tx state.StoreTx) error {
		if err := p.Write(native(t, tx).Native(), "k", "v"); err != nil {
			return err
		}
		_, err := tx.Put("c", row("a", "1"))
		return err
	})
	if v, ok := committed(t, s, p, "k"); !ok || v != "v" {
		t.Fatalf("the record: %q %v", v, ok)
	}
	if p := readAll(t, s, "c", 0); len(p.Rows) != 1 {
		t.Fatalf("the row: %+v", p.Rows)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = open(t, true)
	if s == nil {
		return
	}
	if _, err := s.Open(ctx(t)); err != nil {
		t.Fatal(err)
	}
	if v, ok := committed(t, s, p, "k"); !ok || v != "v" {
		t.Fatalf("the record after reopening: %q %v", v, ok)
	}
	if p := readAll(t, s, "c", 0); len(p.Rows) != 1 {
		t.Fatalf("the row after reopening: %+v", p.Rows)
	}
}

func nativeRollsBackWithFn(t *testing.T, open func(*testing.T, bool) state.Store, p Probe) {
	s := mustOpen(t, open)
	err := s.Update(ctx(t), func(tx state.StoreTx) error {
		if err := p.Write(native(t, tx).Native(), "k", "v"); err != nil {
			return err
		}
		if _, err := tx.Put("c", row("a", "1")); err != nil {
			return err
		}
		return errTest
	})
	if !errors.Is(err, errTest) {
		t.Fatalf("update: %v", err)
	}
	if _, ok := committed(t, s, p, "k"); ok {
		t.Fatal("the record of a failed update was kept")
	}
	if p := readAll(t, s, "c", 0); len(p.Rows) != 0 {
		t.Fatalf("the row of a failed update was kept: %+v", p.Rows)
	}
}

func nativeSeesOwnWrites(t *testing.T, open func(*testing.T, bool) state.Store, p Probe) {
	s := mustOpen(t, open)
	update(t, s, func(tx state.StoreTx) error {
		n := native(t, tx).Native()
		if err := p.Write(n, "k", "v"); err != nil {
			return err
		}
		if v, ok, err := p.Read(n, "k"); err != nil || !ok || v != "v" {
			t.Errorf("read in its update: %q %v %v", v, ok, err)
		}
		// A concurrent read sees only what is committed, without waiting.
		seen := make(chan bool, 1)
		go func() {
			_, ok, err := p.ReadCommitted(s, "k")
			if err != nil {
				t.Error(err)
			}
			seen <- ok
		}()
		select {
		case ok := <-seen:
			if ok {
				t.Error("an uncommitted record was read outside its update")
			}
		case <-time.After(5 * time.Second):
			t.Error("a read waited for an update in progress")
		}
		return nil
	})
}

func nativeEndsWithUpdate(t *testing.T, open func(*testing.T, bool) state.Store, p Probe) {
	s := mustOpen(t, open)
	var kept any
	update(t, s, func(tx state.StoreTx) error {
		n := native(t, tx)
		kept = n.Native()
		if err := p.Write(kept, "before", "v"); err != nil {
			return err
		}
		n.SealNative()
		n.SealNative() // idempotent
		if err := p.Write(kept, "sealed", "v"); !errors.Is(err, state.ErrTxDone) {
			t.Errorf("a write after SealNative: %v", err)
		}
		if _, _, err := p.Read(kept, "before"); !errors.Is(err, state.ErrTxDone) {
			t.Errorf("a read after SealNative: %v", err)
		}
		return nil
	})
	if _, ok := committed(t, s, p, "before"); !ok {
		t.Fatal("the record written before the seal was not kept")
	}
	if _, ok := committed(t, s, p, "sealed"); ok {
		t.Fatal("a record written after the seal was kept")
	}
	// A handle kept by a goroutine after its function returned, without
	// the State sealing it: the store seals it before committing.
	update(t, s, func(tx state.StoreTx) error {
		kept = native(t, tx).Native()
		return nil
	})
	if err := p.Write(kept, "late", "v"); !errors.Is(err, state.ErrTxDone) {
		t.Fatalf("a write after the update: %v", err)
	}
	if _, ok := committed(t, s, p, "late"); ok {
		t.Fatal("a record written after the update was kept")
	}
}

func nativeNotInReadRows(t *testing.T, open func(*testing.T, bool) state.Store, p Probe) {
	s := mustOpen(t, open)
	var v []uint64
	update(t, s, func(tx state.StoreTx) error {
		if err := p.Write(native(t, tx).Native(), "k", "v"); err != nil {
			return err
		}
		n, err := tx.Put("c", row("a", "1"))
		v = append(v, n)
		return err
	})
	update(t, s, func(tx state.StoreTx) error {
		return p.Write(native(t, tx).Native(), "k2", "v")
	})
	page := readAll(t, s, "c", 0)
	if len(page.Rows) != 1 || page.Head != v[0] {
		t.Fatalf("records showed in rows: %+v", page)
	}
	if other := readAll(t, s, "k", 0); len(other.Rows) != 0 {
		t.Fatalf("records showed as a collection: %+v", other.Rows)
	}
}
