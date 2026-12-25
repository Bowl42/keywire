package storetest

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/state"
)

// RunFeeds checks the feeds of the stores open makes, which must be
// state.FeedStores (spec/state.md, 4.2); open is as for Run.
func RunFeeds(t *testing.T, open func(t *testing.T, reopen bool) state.Store) {
	for _, c := range []struct {
		name string
		f    func(*testing.T, func(*testing.T, bool) state.Store)
	}{
		{"FeedAppendsInOrder", feedAppendsInOrder},
		{"FeedPagesAreBounded", feedPagesAreBounded},
		{"FeedFailedUpdateKeepsNothing", feedFailedUpdateKeepsNothing},
		{"FeedTrimRaisesStart", feedTrimRaisesStart},
		{"FeedDropStartsOver", feedDropStartsOver},
		{"FeedReadIsSnapshot", feedReadIsSnapshot},
		{"FeedSurvivesReopen", feedSurvivesReopen},
	} {
		t.Run(c.name, func(t *testing.T) { c.f(t, open) })
	}
}

func feedStore(t *testing.T, s state.Store) state.FeedStore {
	t.Helper()
	f, ok := s.(state.FeedStore)
	if !ok {
		t.Fatalf("%T is no state.FeedStore", s)
	}
	return f
}

func feedTx(tx state.StoreTx) (state.FeedStoreTx, error) {
	f, ok := tx.(state.FeedStoreTx)
	if !ok {
		return nil, fmt.Errorf("%T is no state.FeedStoreTx", tx)
	}
	return f, nil
}

// appendFeed appends each of data to feed at nowMs in one Update.
func appendFeed(t *testing.T, s state.Store, feed string, nowMs uint64, data ...string) []state.FeedEntry {
	t.Helper()
	var out []state.FeedEntry
	update(t, s, func(tx state.StoreTx) error {
		f, err := feedTx(tx)
		if err != nil {
			return err
		}
		for _, d := range data {
			e, err := f.AppendFeed(feed, []byte(d), nowMs)
			if err != nil {
				return err
			}
			out = append(out, e)
		}
		return nil
	})
	return out
}

func readFeed(t *testing.T, s state.Store, feed string, after uint64) state.FeedPage {
	t.Helper()
	p, err := feedStore(t, s).ReadFeed(ctx(t), feed, after, 1<<20, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func checkEntries(t *testing.T, got []state.FeedEntry, from uint64, data ...string) {
	t.Helper()
	if len(got) != len(data) {
		t.Fatalf("%d entries, want %d", len(got), len(data))
	}
	for i, e := range got {
		if e.Seq != from+uint64(i) || string(e.Data) != data[i] {
			t.Fatalf("entry %d: seq %d %q, want %d %q", i, e.Seq, e.Data, from+uint64(i), data[i])
		}
	}
}

// feedAppendsInOrder: each append takes the next sequence number, times
// never decrease, entries read back byte for byte, and a feed not held
// reads empty with Start 1.
func feedAppendsInOrder(t *testing.T, open func(*testing.T, bool) state.Store) {
	s := mustOpen(t, open)
	if p := readFeed(t, s, "f", 0); p.Start != 1 || p.Head != 0 || p.Nonce != ([16]byte{}) || len(p.Entries) != 0 {
		t.Fatalf("a feed not held: %+v", p)
	}
	a := appendFeed(t, s, "f", 1000, "a", "", "c")
	b := appendFeed(t, s, "f", 900, "d")
	appendFeed(t, s, "g", 5, "other")
	if a[0].Seq != 1 || a[2].Seq != 3 || b[0].Seq != 4 || b[0].TimeMs != 1000 {
		t.Fatalf("appended %+v then %+v", a, b)
	}
	p := readFeed(t, s, "f", 0)
	if p.Start != 1 || p.Head != 4 || p.LastMs != 1000 || p.Nonce == ([16]byte{}) {
		t.Fatalf("meta %+v", p.FeedMeta)
	}
	checkEntries(t, p.Entries, 1, "a", "", "c", "d")
	if p.Entries[1].Data == nil {
		t.Fatal("an empty entry read back as nil")
	}
	checkEntries(t, readFeed(t, s, "f", 2).Entries, 3, "c", "d")
	if p := readFeed(t, s, "f", 4); len(p.Entries) != 0 || p.Head != 4 {
		t.Fatalf("after the head: %+v", p)
	}
	if g := readFeed(t, s, "g", 0); g.Nonce == p.Nonce || len(g.Entries) != 1 {
		t.Fatalf("another feed: %+v", g)
	}
}

// feedPagesAreBounded: limit and maxBytes, but at least one entry.
func feedPagesAreBounded(t *testing.T, open func(*testing.T, bool) state.Store) {
	s := mustOpen(t, open)
	appendFeed(t, s, "f", 1, "aaaa", "bbbb", "cccc", "dddd")
	fs := feedStore(t, s)
	p, err := fs.ReadFeed(ctx(t), "f", 0, 3, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	checkEntries(t, p.Entries, 1, "aaaa", "bbbb", "cccc")
	if p, err = fs.ReadFeed(ctx(t), "f", 1, 10, 9); err != nil {
		t.Fatal(err)
	}
	checkEntries(t, p.Entries, 2, "bbbb", "cccc")
	if p, err = fs.ReadFeed(ctx(t), "f", 0, 10, 1); err != nil {
		t.Fatal(err)
	}
	checkEntries(t, p.Entries, 1, "aaaa")
}

// feedFailedUpdateKeepsNothing: an erroring fn keeps no entry and no
// feed, and the next append takes the sequence number the failed one
// took.
func feedFailedUpdateKeepsNothing(t *testing.T, open func(*testing.T, bool) state.Store) {
	s := mustOpen(t, open)
	appendFeed(t, s, "f", 1, "kept")
	errBoom := errors.New("boom")
	err := s.Update(ctx(t), func(tx state.StoreTx) error {
		f, err := feedTx(tx)
		if err != nil {
			return err
		}
		for _, feed := range []string{"f", "new"} {
			if _, err := f.AppendFeed(feed, []byte("lost"), 2); err != nil {
				return err
			}
		}
		if _, err := f.TrimFeed("f", 100, 0); err != nil {
			return err
		}
		return errBoom
	})
	if !errors.Is(err, errBoom) {
		t.Fatal(err)
	}
	p := readFeed(t, s, "f", 0)
	if p.Head != 1 || p.Start != 1 || p.LastMs != 1 {
		t.Fatalf("meta after a failed update: %+v", p.FeedMeta)
	}
	checkEntries(t, p.Entries, 1, "kept")
	if p := readFeed(t, s, "new", 0); p.Head != 0 || p.Nonce != ([16]byte{}) {
		t.Fatalf("a feed created by a failed update: %+v", p)
	}
	if e := appendFeed(t, s, "f", 3, "next"); e[0].Seq != 2 {
		t.Fatalf("next append %+v", e)
	}
}

// feedTrimRaisesStart: TrimFeed by sequence number and by time drops a
// prefix and raises Start, within the transaction and after it; trimming
// everything leaves Start at Head+1 and appends go on from the head.
func feedTrimRaisesStart(t *testing.T, open func(*testing.T, bool) state.Store) {
	s := mustOpen(t, open)
	appendFeed(t, s, "f", 10, "a", "b")
	appendFeed(t, s, "f", 20, "c", "d")
	appendFeed(t, s, "f", 30, "e")
	trim := func(before, beforeMs uint64, want int, start uint64) {
		t.Helper()
		update(t, s, func(tx state.StoreTx) error {
			f, err := feedTx(tx)
			if err != nil {
				return err
			}
			n, err := f.TrimFeed("f", before, beforeMs)
			if err != nil {
				return err
			}
			m, ok, err := f.FeedMeta("f")
			if err != nil {
				return err
			}
			if n != want || !ok || m.Start != start {
				return fmt.Errorf("trimmed %d to %+v, want %d to start %d", n, m, want, start)
			}
			return nil
		})
	}
	trim(2, 0, 1, 2)
	checkEntries(t, readFeed(t, s, "f", 0).Entries, 2, "b", "c", "d", "e")
	trim(0, 20, 1, 3)
	trim(1, 15, 0, 3)
	trim(4, 25, 2, 5)
	p := readFeed(t, s, "f", 0)
	if p.Start != 5 || p.Head != 5 {
		t.Fatalf("meta %+v", p.FeedMeta)
	}
	checkEntries(t, p.Entries, 5, "e")
	trim(100, 0, 1, 6)
	if p := readFeed(t, s, "f", 0); p.Start != 6 || p.Head != 5 || len(p.Entries) != 0 || p.LastMs != 30 {
		t.Fatalf("trimmed whole: %+v", p)
	}
	if e := appendFeed(t, s, "f", 1, "f"); e[0].Seq != 6 || e[0].TimeMs != 30 {
		t.Fatalf("after trimming whole: %+v", e)
	}
	// Entries appended and trimmed in one transaction are never kept.
	update(t, s, func(tx state.StoreTx) error {
		f, err := feedTx(tx)
		if err != nil {
			return err
		}
		for _, d := range []string{"g", "h", "i"} {
			if _, err := f.AppendFeed("f", []byte(d), 40); err != nil {
				return err
			}
		}
		_, err = f.TrimFeed("f", 8, 0)
		return err
	})
	checkEntries(t, readFeed(t, s, "f", 0).Entries, 8, "h", "i")
}

// feedDropStartsOver: DropFeed removes the feed; written again, it starts
// at sequence number 1 under a new nonce. Feeds lists those held.
func feedDropStartsOver(t *testing.T, open func(*testing.T, bool) state.Store) {
	s := mustOpen(t, open)
	appendFeed(t, s, "a", 1, "1")
	appendFeed(t, s, "b", 1, "1", "2")
	appendFeed(t, s, "c", 1, "1")
	old := readFeed(t, s, "b", 0).Nonce
	var names []string
	update(t, s, func(tx state.StoreTx) error {
		f, err := feedTx(tx)
		if err != nil {
			return err
		}
		if err := f.DropFeed("b"); err != nil {
			return err
		}
		if err := f.DropFeed("never"); err != nil {
			return err
		}
		if _, ok, err := f.FeedMeta("b"); ok || err != nil {
			return fmt.Errorf("a dropped feed held in its transaction: %v", err)
		}
		names, err = f.Feeds("", 10)
		return err
	})
	if fmt.Sprint(names) != "[a c]" {
		t.Fatalf("feeds %v", names)
	}
	if p := readFeed(t, s, "b", 0); p.Head != 0 || len(p.Entries) != 0 || p.Nonce != ([16]byte{}) {
		t.Fatalf("a dropped feed: %+v", p)
	}
	e := appendFeed(t, s, "b", 2, "again")
	p := readFeed(t, s, "b", 0)
	if e[0].Seq != 1 || p.Nonce == old || p.Nonce == ([16]byte{}) {
		t.Fatalf("written again: %+v, %+v", e, p.FeedMeta)
	}
	update(t, s, func(tx state.StoreTx) error {
		f, err := feedTx(tx)
		if err != nil {
			return err
		}
		names, err = f.Feeds("a", 1)
		return err
	})
	if fmt.Sprint(names) != "[b]" {
		t.Fatalf("feeds after a, at most 1: %v", names)
	}
}

// feedReadIsSnapshot: ReadFeed during an Update that appended and has not
// committed sees none of it, without waiting.
func feedReadIsSnapshot(t *testing.T, open func(*testing.T, bool) state.Store) {
	s := mustOpen(t, open)
	appendFeed(t, s, "f", 1, "kept")
	update(t, s, func(tx state.StoreTx) error {
		f, err := feedTx(tx)
		if err != nil {
			return err
		}
		if _, err := f.AppendFeed("f", []byte("pending"), 2); err != nil {
			return err
		}
		got := make(chan state.FeedPage, 1)
		go func() {
			p, err := feedStore(t, s).ReadFeed(ctx(t), "f", 0, 10, 1<<20)
			if err != nil {
				t.Error(err)
			}
			got <- p
		}()
		select {
		case p := <-got:
			if p.Head != 1 || len(p.Entries) != 1 {
				t.Errorf("an uncommitted entry was read: %+v", p)
			}
		case <-time.After(5 * time.Second):
			t.Error("ReadFeed waited for an Update in progress")
		}
		return nil
	})
	checkEntries(t, readFeed(t, s, "f", 0).Entries, 1, "kept", "pending")
}

// feedSurvivesReopen: a persistent store keeps entries, meta and nonce.
func feedSurvivesReopen(t *testing.T, open func(*testing.T, bool) state.Store) {
	s := mustOpen(t, open)
	appendFeed(t, s, "f", 7, "a", "b")
	before := readFeed(t, s, "f", 0)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = open(t, true)
	if s == nil {
		t.Skip("the store keeps nothing across reopening")
	}
	if _, err := s.Open(ctx(t)); err != nil {
		t.Fatal(err)
	}
	after := readFeed(t, s, "f", 0)
	if after.FeedMeta != before.FeedMeta || len(after.Entries) != 2 || !bytes.Equal(after.Entries[1].Data, []byte("b")) || after.Entries[1].TimeMs != 7 {
		t.Fatalf("reopened %+v, was %+v", after, before)
	}
}
