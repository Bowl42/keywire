// Package storetest checks that a state.Store keeps the rules every store
// keeps (spec/state.md, section 4.2). Run it from a store's own tests.
package storetest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/state"
)

// Run checks the stores open makes. open returns an empty store, or with
// reopen set, the store at the same place as the last one it returned,
// closed first; a store that keeps nothing across reopening skips that
// case by returning nil.
func Run(t *testing.T, open func(t *testing.T, reopen bool) state.Store) {
	for _, c := range []struct {
		name string
		f    func(*testing.T, func(*testing.T, bool) state.Store)
	}{
		{"VersionsFollowChanges", versionsFollowChanges},
		{"PagesAreBounded", pagesAreBounded},
		{"PagesAreSnapshots", pagesAreSnapshots},
		{"FailedUpdateKeepsNothing", failedUpdateKeepsNothing},
		{"TxGetSeesOwnWritesOnly", txGetSeesOwnWritesOnly},
		{"TombstoneOfAbsentRowIsKept", tombstoneOfAbsentRowIsKept},
		{"PurgeRaisesFloor", purgeRaisesFloor},
		{"StampsKeptExactly", stampsKeptExactly},
		{"OutcomesKeptAndDropped", outcomesKeptAndDropped},
		{"OutcomeReadIsSnapshot", outcomeReadIsSnapshot},
		{"OutcomeResultsKept", outcomeResultsKept},
		{"DiscardIsLocal", discardIsLocal},
		{"DropRemovesCollection", dropRemovesCollection},
		{"DropFloorSurvivesReopen", dropFloorSurvivesReopen},
		{"EpochAndHeadSurviveReopen", epochAndHeadSurviveReopen},
		{"ReadersConverge", readersConverge},
	} {
		t.Run(c.name, func(t *testing.T) { c.f(t, open) })
	}
}

func ctx(t *testing.T) context.Context { return t.Context() }

func mustOpen(t *testing.T, open func(*testing.T, bool) state.Store) state.Store {
	t.Helper()
	s := open(t, false)
	if _, err := s.Open(ctx(t)); err != nil {
		t.Fatal(err)
	}
	return s
}

func update(t *testing.T, s state.Store, fn func(state.StoreTx) error) {
	t.Helper()
	if err := s.Update(ctx(t), fn); err != nil {
		t.Fatal(err)
	}
}

func put(t *testing.T, s state.Store, collection string, rows ...state.Row) []uint64 {
	t.Helper()
	var versions []uint64
	update(t, s, func(tx state.StoreTx) error {
		for _, r := range rows {
			v, err := tx.Put(collection, r)
			if err != nil {
				return err
			}
			versions = append(versions, v)
		}
		return nil
	})
	return versions
}

func readAll(t *testing.T, s state.Store, collection string, after uint64) state.Page {
	t.Helper()
	p, err := s.ReadRows(ctx(t), collection, after, 1<<20, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func row(id, data string) state.Row { return state.Row{ID: id, Data: []byte(data)} }

func versionsFollowChanges(t *testing.T, open func(*testing.T, bool) state.Store) {
	s := mustOpen(t, open)
	v := put(t, s, "c", row("a", "1"), row("b", "1"))
	v2 := put(t, s, "d", row("a", "1"))
	v3 := put(t, s, "c", row("a", "2"))
	if v[1] <= v[0] || v2[0] <= v[1] || v3[0] <= v2[0] {
		t.Fatalf("versions %v %v %v", v, v2, v3)
	}
	p := readAll(t, s, "c", 0)
	if len(p.Rows) != 2 || p.Rows[0].ID != "b" || p.Rows[1].ID != "a" || p.Rows[1].Version != v3[0] || string(p.Rows[1].Data) != "2" {
		t.Fatalf("rows %+v", p.Rows)
	}
	if p.Head != v3[0] {
		t.Fatalf("head %d", p.Head)
	}
	if p := readAll(t, s, "c", v[1]); len(p.Rows) != 1 || p.Rows[0].ID != "a" {
		t.Fatalf("after: %+v", p.Rows)
	}
}

func pagesAreBounded(t *testing.T, open func(*testing.T, bool) state.Store) {
	s := mustOpen(t, open)
	put(t, s, "c", row("a", "12345"), row("b", "12345"), row("c", "12345"), row("d", ""))
	p, err := s.ReadRows(ctx(t), "c", 0, 2, 1<<20)
	if err != nil || len(p.Rows) != 2 || !p.More {
		t.Fatalf("limit: %+v %v", p, err)
	}
	// Each row counts 6 bytes: two fit 12, a third does not.
	p, _ = s.ReadRows(ctx(t), "c", 0, 10, 13)
	if len(p.Rows) != 2 || !p.More {
		t.Fatalf("maxBytes: %d rows, more %v", len(p.Rows), p.More)
	}
	p, _ = s.ReadRows(ctx(t), "c", 0, 10, 1)
	if len(p.Rows) != 1 || !p.More {
		t.Fatalf("at least one: %d rows", len(p.Rows))
	}
	p, _ = s.ReadRows(ctx(t), "c", p.Rows[0].Version, 10, 1<<20)
	if len(p.Rows) != 3 || p.More {
		t.Fatalf("the rest: %d rows, more %v", len(p.Rows), p.More)
	}
}

func pagesAreSnapshots(t *testing.T, open func(*testing.T, bool) state.Store) {
	s := mustOpen(t, open)
	put(t, s, "c", row("a", "0"), row("b", "0"))
	var wg sync.WaitGroup
	done := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 1; i <= 100; i++ {
			n := fmt.Sprint(i)
			// Both rows change in one transaction: a page never shows one
			// changed and not the other.
			put(t, s, "c", row("a", n), row("b", n))
		}
		close(done)
	}()
	for {
		p, err := s.ReadRows(ctx(t), "c", 0, 10, 1<<20)
		if err != nil {
			t.Error(err)
			break
		}
		if len(p.Rows) != 2 || !bytes.Equal(p.Rows[0].Data, p.Rows[1].Data) || p.Rows[1].Version != p.Head {
			t.Errorf("a page of two commits: %+v", p)
			break
		}
		select {
		case <-done:
			wg.Wait()
			return
		default:
		}
	}
	wg.Wait()
}

var errTest = errors.New("test")

func failedUpdateKeepsNothing(t *testing.T, open func(*testing.T, bool) state.Store) {
	s := mustOpen(t, open)
	put(t, s, "c", row("a", "1"))
	before := readAll(t, s, "c", 0)
	key := state.CommandKey{ID: [16]byte{1}}
	err := s.Update(ctx(t), func(tx state.StoreTx) error {
		if _, err := tx.Put("c", row("a", "2")); err != nil {
			return err
		}
		if _, err := tx.Put("c", row("b", "2")); err != nil {
			return err
		}
		if err := tx.PutOutcome(key, state.Outcome{At: 1}); err != nil {
			return err
		}
		return errTest
	})
	if !errors.Is(err, errTest) {
		t.Fatalf("update: %v", err)
	}
	after := readAll(t, s, "c", 0)
	if after.Head != before.Head || len(after.Rows) != 1 || string(after.Rows[0].Data) != "1" {
		t.Fatalf("kept %+v", after)
	}
	update(t, s, func(tx state.StoreTx) error {
		if _, ok, _ := tx.Outcome(key); ok {
			t.Error("the outcome was kept")
		}
		return nil
	})
}

func txGetSeesOwnWritesOnly(t *testing.T, open func(*testing.T, bool) state.Store) {
	s := mustOpen(t, open)
	put(t, s, "c", row("a", "1"))
	inside := make(chan struct{})
	release := make(chan struct{})
	go func() {
		_ = s.Update(context.Background(), func(tx state.StoreTx) error {
			if _, err := tx.Put("c", row("a", "2")); err != nil {
				return err
			}
			r, ok, err := tx.Get("c", "a")
			if err != nil || !ok || string(r.Data) != "2" {
				t.Errorf("own write not seen: %+v %v %v", r, ok, err)
			}
			close(inside)
			<-release
			return errTest
		})
	}()
	<-inside
	p, _ := s.ReadRows(ctx(t), "c", 0, 10, 1<<20)
	close(release)
	if len(p.Rows) != 1 || string(p.Rows[0].Data) != "1" {
		t.Fatalf("an uncommitted write read: %+v", p.Rows)
	}
}

func tombstoneOfAbsentRowIsKept(t *testing.T, open func(*testing.T, bool) state.Store) {
	s := mustOpen(t, open)
	put(t, s, "c", row("a", "1"))
	head := readAll(t, s, "c", 0).Head
	put(t, s, "c", state.Row{ID: "absent", Deleted: true})
	p := readAll(t, s, "c", 0)
	if p.Head != head+1 || len(p.Rows) != 2 || p.Rows[1].ID != "absent" || !p.Rows[1].Deleted {
		t.Fatalf("a tombstone of an id not held: %+v", p)
	}
}

func purgeRaisesFloor(t *testing.T, open func(*testing.T, bool) state.Store) {
	s := mustOpen(t, open)
	put(t, s, "c", row("a", "1"), row("b", "1"), row("c", "1"))
	v := put(t, s, "c", state.Row{ID: "a", Deleted: true}, state.Row{ID: "b", Deleted: true})
	update(t, s, func(tx state.StoreTx) error {
		n, err := tx.Tombstones("c")
		if err != nil || n != 2 {
			t.Errorf("tombstones %d %v", n, err)
		}
		id, ok, err := tx.OldestTombstone("c")
		if err != nil || !ok || id != "a" {
			t.Errorf("oldest %q %v %v", id, ok, err)
		}
		if err := tx.Purge("c", "a"); err != nil {
			return err
		}
		if id, ok, _ := tx.OldestTombstone("c"); !ok || id != "b" {
			t.Errorf("oldest after purge %q", id)
		}
		return nil
	})
	p := readAll(t, s, "c", 0)
	if p.Floor != v[0] || len(p.Rows) != 2 {
		t.Fatalf("floor %d, rows %+v", p.Floor, p.Rows)
	}
	update(t, s, func(tx state.StoreTx) error {
		if n, _ := tx.Tombstones("c"); n != 1 {
			t.Errorf("tombstones %d", n)
		}
		// Purging a live row does nothing.
		return tx.Purge("c", "c")
	})
	if p := readAll(t, s, "c", 0); len(p.Rows) != 2 {
		t.Fatalf("a live row purged: %+v", p.Rows)
	}
}

func stampsKeptExactly(t *testing.T, open func(*testing.T, bool) state.Store) {
	s := mustOpen(t, open)
	stamp := state.Stamp{TimeMs: 1<<53 - 1, Counter: 1<<32 - 1, Writer: keywire.Key{1, 2, 3}}
	data := []byte{0, 0xff, 'x', 0}
	put(t, s, "c", state.Row{ID: "日本/ id", Data: data, Stamp: stamp}, state.Row{ID: "gone", Deleted: true, Stamp: stamp})
	p := readAll(t, s, "c", 0)
	if len(p.Rows) != 2 || p.Rows[0].Stamp != stamp || !bytes.Equal(p.Rows[0].Data, data) || p.Rows[0].ID != "日本/ id" ||
		p.Rows[1].ID != "gone" || !p.Rows[1].Deleted || p.Rows[1].Stamp != stamp {
		t.Fatalf("rows %+v", p.Rows)
	}
	put(t, s, "c", state.Row{ID: "t", Stamp: stamp}, state.Row{ID: "t", Deleted: true, Stamp: state.Stamp{TimeMs: 5, Writer: keywire.Key{9}}})
	p = readAll(t, s, "c", 0)
	if last := p.Rows[len(p.Rows)-1]; !last.Deleted || last.Stamp.TimeMs != 5 || last.Stamp.Writer != (keywire.Key{9}) {
		t.Fatalf("a tombstone's stamp: %+v", last)
	}
}

func outcomesKeptAndDropped(t *testing.T, open func(*testing.T, bool) state.Store) {
	s := mustOpen(t, open)
	key := func(i byte) state.CommandKey { return state.CommandKey{Peer: keywire.Key{i}, ID: [16]byte{i}} }
	update(t, s, func(tx state.StoreTx) error {
		for i := byte(1); i <= 5; i++ {
			if err := tx.PutOutcome(key(i), state.Outcome{Name: "cmd", Digest: [32]byte{i}, Rejected: i%2 == 0, Code: "no", Message: "m", At: uint64(i) * 10}); err != nil {
				return err
			}
		}
		if n, _ := tx.Outcomes(); n != 5 {
			t.Errorf("outcomes %d", n)
		}
		return tx.SetOutcomeMeta(state.OutcomeMeta{Epoch: [16]byte{1}, StoreEpoch: [16]byte{2}, Clock: 7, AgeMs: 8})
	})
	update(t, s, func(tx state.StoreTx) error {
		o, ok, _ := tx.Outcome(key(2))
		if !ok || o.Name != "cmd" || o.Digest != ([32]byte{2}) || !o.Rejected || o.Code != "no" || o.Message != "m" || o.At != 20 {
			t.Errorf("outcome %+v", o)
		}
		// Older than 35: 10, 20, 30; at most 2 of them, oldest first.
		n, err := tx.DropOutcomes(35, 2)
		if err != nil || n != 2 {
			t.Errorf("dropped %d %v", n, err)
		}
		return nil
	})
	update(t, s, func(tx state.StoreTx) error {
		for i, want := range []bool{false, false, true, true, true} {
			if _, ok, _ := tx.Outcome(key(byte(i + 1))); ok != want {
				t.Errorf("outcome %d kept %v", i+1, ok)
			}
		}
		if n, _ := tx.Outcomes(); n != 3 {
			t.Errorf("outcomes %d", n)
		}
		m, ok, _ := tx.OutcomeMeta()
		if !ok || m != (state.OutcomeMeta{Epoch: [16]byte{1}, StoreEpoch: [16]byte{2}, Clock: 7, AgeMs: 8}) {
			t.Errorf("meta %+v", m)
		}
		return tx.DropAllOutcomes()
	})
	update(t, s, func(tx state.StoreTx) error {
		if n, _ := tx.Outcomes(); n != 0 {
			t.Errorf("outcomes %d", n)
		}
		return nil
	})
}

func discardIsLocal(t *testing.T, open func(*testing.T, bool) state.Store) {
	s := mustOpen(t, open)
	put(t, s, "c", row("a", "1"), row("b", "1"))
	put(t, s, "c", state.Row{ID: "b", Deleted: true})
	put(t, s, "other", row("a", "1"))
	head := readAll(t, s, "c", 0).Head
	update(t, s, func(tx state.StoreTx) error {
		if err := tx.Discard("c"); err != nil {
			return err
		}
		if _, ok, _ := tx.Get("c", "a"); ok {
			t.Error("a discarded row read in its transaction")
		}
		return nil
	})
	p := readAll(t, s, "c", 0)
	if len(p.Rows) != 0 || p.Head != head+1 || p.Floor != head+1 {
		t.Fatalf("after discard: %+v (head was %d)", p, head)
	}
	update(t, s, func(tx state.StoreTx) error {
		if n, _ := tx.Tombstones("c"); n != 0 {
			t.Errorf("tombstones %d", n)
		}
		return nil
	})
	if p := readAll(t, s, "other", 0); len(p.Rows) != 1 {
		t.Fatalf("another collection: %+v", p.Rows)
	}
	// The collection is written again after.
	v := put(t, s, "c", row("z", "1"))
	if p := readAll(t, s, "c", 0); len(p.Rows) != 1 || p.Rows[0].Version != v[0] || v[0] <= head+1 {
		t.Fatalf("written again: %+v", p.Rows)
	}
}

func dropRemovesCollection(t *testing.T, open func(*testing.T, bool) state.Store) {
	s := mustOpen(t, open)
	put(t, s, "c", row("a", "1"), row("b", "1"))
	put(t, s, "c", state.Row{ID: "b", Deleted: true})
	put(t, s, "other", row("a", "1"))
	head := readAll(t, s, "c", 0).Head
	if p := readAll(t, s, "never", 0); p.Floor != 0 {
		t.Fatalf("a collection never written before any Drop: floor %d", p.Floor)
	}
	// A failed Update keeps the collection.
	if err := s.Update(ctx(t), func(tx state.StoreTx) error {
		if err := tx.Drop("c"); err != nil {
			return err
		}
		return errTest
	}); !errors.Is(err, errTest) {
		t.Fatalf("update: %v", err)
	}
	if p := readAll(t, s, "c", 0); len(p.Rows) != 2 || p.Head != head {
		t.Fatalf("a failed Drop kept: %+v", p)
	}
	update(t, s, func(tx state.StoreTx) error {
		if err := tx.Drop("c"); err != nil {
			return err
		}
		if _, ok, _ := tx.Get("c", "a"); ok {
			t.Error("a dropped row read in its transaction")
		}
		if n, _ := tx.Tombstones("c"); n != 0 {
			t.Errorf("tombstones %d in the transaction", n)
		}
		// Dropped already: nothing more to do.
		return tx.Drop("c")
	})
	drop := head + 1
	for _, name := range []string{"c", "never"} {
		if p := readAll(t, s, name, 0); len(p.Rows) != 0 || p.Head != drop || p.Floor != drop {
			t.Fatalf("%s after the drop: %+v (head was %d)", name, p, head)
		}
	}
	if p := readAll(t, s, "other", 0); len(p.Rows) != 1 || p.Floor != 0 {
		t.Fatalf("another collection: %+v", p)
	}
	// A collection not held: nothing changes, no version is consumed.
	update(t, s, func(tx state.StoreTx) error { return tx.Drop("never") })
	if p := readAll(t, s, "c", 0); p.Head != drop {
		t.Fatalf("a Drop of nothing consumed a version: head %d, want %d", p.Head, drop)
	}
	// Created again, it starts at the drop floor, and is dropped again.
	v := put(t, s, "c", row("z", "1"))
	p := readAll(t, s, "c", 0)
	if len(p.Rows) != 1 || p.Rows[0].Version != v[0] || v[0] != drop+1 || p.Floor != drop {
		t.Fatalf("written again: %+v", p)
	}
	update(t, s, func(tx state.StoreTx) error {
		if n, _ := tx.Tombstones("c"); n != 0 {
			t.Errorf("tombstones %d after re-creating", n)
		}
		if _, ok, _ := tx.Get("c", "b"); ok {
			t.Error("a dropped tombstone came back")
		}
		// Dropped and written again in one transaction.
		if err := tx.Drop("c"); err != nil {
			return err
		}
		_, err := tx.Put("c", row("y", "2"))
		return err
	})
	p = readAll(t, s, "c", 0)
	if len(p.Rows) != 1 || p.Rows[0].ID != "y" || p.Floor != drop+2 || p.Head != drop+3 {
		t.Fatalf("dropped and written in one transaction: %+v", p)
	}
}

func dropFloorSurvivesReopen(t *testing.T, open func(*testing.T, bool) state.Store) {
	s := mustOpen(t, open)
	put(t, s, "c", row("a", "1"))
	update(t, s, func(tx state.StoreTx) error { return tx.Drop("c") })
	p := readAll(t, s, "c", 0)
	if p.Floor == 0 || p.Floor != p.Head {
		t.Fatalf("after the drop: %+v", p)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	r := open(t, true)
	if r == nil {
		t.Skip("the store keeps nothing across reopening")
	}
	if _, err := r.Open(ctx(t)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"c", "never"} {
		if again := readAll(t, r, name, 0); again.Floor != p.Floor || again.Head != p.Head || len(again.Rows) != 0 {
			t.Fatalf("%s after reopen: %+v, want floor %d", name, again, p.Floor)
		}
	}
	put(t, r, "c", row("a", "2"))
	if again := readAll(t, r, "c", 0); again.Floor != p.Floor || len(again.Rows) != 1 {
		t.Fatalf("created after reopen: %+v", again)
	}
}

func epochAndHeadSurviveReopen(t *testing.T, open func(*testing.T, bool) state.Store) {
	s := mustOpen(t, open)
	epoch, _ := s.Open(ctx(t))
	put(t, s, "c", row("a", "1"), state.Row{ID: "b", Data: []byte("2"), Stamp: state.Stamp{TimeMs: 3, Writer: keywire.Key{4}}})
	update(t, s, func(tx state.StoreTx) error {
		return tx.PutOutcome(state.CommandKey{ID: [16]byte{1}}, state.Outcome{Code: "c", At: 4})
	})
	head := readAll(t, s, "c", 0).Head
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	r := open(t, true)
	if r == nil {
		t.Skip("the store keeps nothing across reopening")
	}
	again, err := r.Open(ctx(t))
	if err != nil || again != epoch {
		t.Fatalf("epoch %x, was %x (%v)", again, epoch, err)
	}
	p := readAll(t, r, "c", 0)
	if p.Head != head || len(p.Rows) != 2 || p.Rows[1].Stamp.Writer != (keywire.Key{4}) {
		t.Fatalf("after reopen: %+v", p)
	}
	update(t, r, func(tx state.StoreTx) error {
		if o, ok, _ := tx.Outcome(state.CommandKey{ID: [16]byte{1}}); !ok || o.Code != "c" || o.At != 4 {
			t.Errorf("outcome %+v", o)
		}
		return nil
	})
}

func readersConverge(t *testing.T, open func(*testing.T, bool) state.Store) {
	s := mustOpen(t, open)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 200 {
			id := fmt.Sprint(i % 17)
			if i%5 == 4 {
				put(t, s, "c", state.Row{ID: id, Deleted: true})
				// Tombstones are purged, raising the floor, as a State
				// compacts them.
				update(t, s, func(tx state.StoreTx) error {
					if n, _ := tx.Tombstones("c"); n > 2 {
						old, _, _ := tx.OldestTombstone("c")
						return tx.Purge("c", old)
					}
					return nil
				})
				continue
			}
			put(t, s, "c", row(id, fmt.Sprint(i)))
		}
	}()
	// A reader resuming from each cursor, as a subscription does: it reads
	// again from the start when the floor passes its cursor, unless the
	// floor has not moved since it last started (what was purged before
	// then held nothing it has read). Without that exception a reader that
	// fell behind the floor would restart forever, its first page ending
	// below the floor.
	held := map[string]state.Row{}
	var after, started uint64 // started: the floor when it last read from the start
	read := func() {
		p, err := s.ReadRows(ctx(t), "c", after, 3, 1<<20)
		if err != nil {
			t.Error(err)
			return
		}
		if after == 0 {
			started = p.Floor
		} else if p.Floor > max(started, after) {
			clear(held)
			after = 0
			return
		}
		for _, r := range p.Rows {
			if r.Version <= after {
				t.Errorf("version %d after %d", r.Version, after)
			}
			after = r.Version
			held[r.ID] = r
		}
		if !p.More {
			after = max(after, p.Head)
		}
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}
		read()
	}
	for range 100 {
		read()
	}
	want := readAll(t, s, "c", 0)
	var live, got []string
	for _, r := range want.Rows {
		if !r.Deleted {
			live = append(live, r.ID+"="+string(r.Data))
		}
	}
	for _, r := range held {
		if !r.Deleted {
			got = append(got, r.ID+"="+string(r.Data))
		}
	}
	slices.Sort(live)
	slices.Sort(got)
	if !slices.Equal(live, got) {
		t.Fatalf("reader holds %v, the store %v", got, live)
	}
}

// outcomeReadIsSnapshot: Store.Outcome during an Update that put the
// outcome and has not committed returns not found, without waiting for it;
// after the commit, the outcome.
func outcomeReadIsSnapshot(t *testing.T, open func(*testing.T, bool) state.Store) {
	s := mustOpen(t, open)
	key := state.CommandKey{Peer: keywire.Key{9}, ID: [16]byte{9}}
	want := state.Outcome{Name: "cmd", Digest: [32]byte{9}, At: 5}
	update(t, s, func(tx state.StoreTx) error {
		if err := tx.PutOutcome(key, want); err != nil {
			return err
		}
		found := make(chan bool, 1)
		go func() {
			_, ok, err := s.Outcome(ctx(t), key)
			if err != nil {
				t.Error(err)
			}
			found <- ok
		}()
		select {
		case ok := <-found:
			if ok {
				t.Error("an uncommitted outcome was read")
			}
		case <-time.After(5 * time.Second):
			t.Error("Store.Outcome waited for an Update in progress")
		}
		return nil
	})
	o, ok, err := s.Outcome(ctx(t), key)
	if err != nil || !ok || o != want {
		t.Fatalf("after the commit: %+v %v %v", o, ok, err)
	}
	if _, ok, _ := s.Outcome(ctx(t), state.CommandKey{ID: [16]byte{1}}); ok {
		t.Fatal("an outcome never put was read")
	}
}

// outcomeResultsKept: a ResultStore keeps each outcome's result byte for
// byte and counts the results' bytes, kept, replaced and dropped; an
// outcome put without one has none. A store that is no ResultStore, or
// whose StoreTx is no ResultStoreTx, keeps no results and is skipped.
func outcomeResultsKept(t *testing.T, open func(*testing.T, bool) state.Store) {
	s := mustOpen(t, open)
	rs, ok := s.(state.ResultStore)
	update(t, s, func(tx state.StoreTx) error {
		_, txOK := tx.(state.ResultStoreTx)
		ok = ok && txOK
		return nil
	})
	if !ok {
		t.Skip("the store keeps no command results (state.ResultStore and state.ResultStoreTx)")
	}
	key := func(i byte) state.CommandKey { return state.CommandKey{Peer: keywire.Key{i}, ID: [16]byte{i}} }
	result := func(i byte) []byte { return bytes.Repeat([]byte{i}, 10*int(i)) }
	results := func(tx state.StoreTx) state.ResultStoreTx { return tx.(state.ResultStoreTx) }
	update(t, s, func(tx state.StoreTx) error {
		rtx := results(tx)
		for i := byte(1); i <= 4; i++ {
			o := state.Outcome{Name: "cmd", Digest: [32]byte{i}, At: uint64(i) * 10}
			// Replaced once: only the last result counts.
			if err := rtx.PutOutcomeResult(key(i), o, make([]byte, 99)); err != nil {
				return err
			}
			if err := rtx.PutOutcomeResult(key(i), o, result(i)); err != nil {
				return err
			}
		}
		// Put without a result: none, its earlier one no longer counted.
		if err := rtx.PutOutcomeResult(key(5), state.Outcome{Name: "cmd", Digest: [32]byte{5}, At: 50}, []byte("x")); err != nil {
			return err
		}
		if err := tx.PutOutcome(key(5), state.Outcome{Name: "cmd", Digest: [32]byte{5}, Rejected: true, Code: "no", At: 50}); err != nil {
			return err
		}
		if n, err := rtx.OutcomeResultBytes(); err != nil || n != 100 {
			t.Errorf("result bytes %d %v", n, err)
		}
		return nil
	})
	o, r, ok, err := rs.OutcomeResult(ctx(t), key(3))
	if err != nil || !ok || o.Digest != ([32]byte{3}) || !bytes.Equal(r, result(3)) {
		t.Fatalf("committed: %+v %x %v %v", o, r, ok, err)
	}
	if o, r, ok, _ := rs.OutcomeResult(ctx(t), key(5)); !ok || !o.Rejected || r != nil {
		t.Fatalf("put without a result: %+v %x %v", o, r, ok)
	}
	if _, r, ok, _ := rs.OutcomeResult(ctx(t), key(9)); ok || r != nil {
		t.Fatal("an outcome never put was read")
	}
	update(t, s, func(tx state.StoreTx) error {
		rtx := results(tx)
		if _, r, ok, _ := rtx.OutcomeResult(key(2)); !ok || !bytes.Equal(r, result(2)) {
			t.Errorf("in the Tx: %x %v", r, ok)
		}
		// Older than 35: 10, 20, 30; at most 2 of them, oldest first.
		n, size, err := rtx.DropOutcomeResults(35, 2)
		if err != nil || n != 2 || size != 30 {
			t.Errorf("dropped %d of %d result bytes: %v", n, size, err)
		}
		if n, _ := rtx.OutcomeResultBytes(); n != 70 {
			t.Errorf("result bytes %d", n)
		}
		return nil
	})
	update(t, s, func(tx state.StoreTx) error {
		rtx := results(tx)
		if n, _ := rtx.OutcomeResultBytes(); n != 70 {
			t.Errorf("result bytes %d after the commit", n)
		}
		if err := tx.DropAllOutcomes(); err != nil {
			return err
		}
		if n, _ := rtx.OutcomeResultBytes(); n != 0 {
			t.Errorf("result bytes %d after DropAllOutcomes", n)
		}
		return nil
	})
}
