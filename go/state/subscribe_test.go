package state

import (
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/statepb"
	"github.com/openvandra/keywire/go/internal/statewire"
)

// mirror applies batches as a client does.
type mirror struct {
	rows   map[string]string
	seen   map[string]bool
	cursor *Cursor
	resets int
	synced bool
}

func (m *mirror) apply(b Batch) {
	if m.rows == nil {
		m.rows = map[string]string{}
	}
	if b.Reset {
		m.resets++
		m.seen = map[string]bool{}
	}
	for _, r := range b.Rows {
		if r.Deleted {
			delete(m.rows, r.ID)
		} else {
			m.rows[r.ID] = string(r.Data)
		}
		if m.seen != nil {
			m.seen[r.ID] = true
		}
	}
	if b.Synced && m.seen != nil {
		for id := range m.rows {
			if !m.seen[id] {
				delete(m.rows, id)
			}
		}
		m.seen = nil
	}
	c := b.Cursor
	m.cursor, m.synced = &c, b.Synced
}

// sync reads batches until the mirror has caught up.
func (m *mirror) sync(t *testing.T, s *Subscription) {
	t.Helper()
	for m.synced = false; !m.synced; {
		m.apply(next(t, s))
	}
}

func subscribe(t *testing.T, cl *Client, collection string, from *Cursor) *Subscription {
	t.Helper()
	s, err := cl.Subscribe(testCtx(t), collection, from)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func nodeWith(t testing.TB, opts Options, setup ...func(*State)) *State {
	t.Helper()
	if opts.Collections == nil {
		opts.Collections = []Collection{{Name: "s", Mode: Owned, Access: Members}, {Name: "other", Mode: Owned, Access: Members}, {Name: "empty", Mode: Owned, Access: Members}}
	}
	st := openState(t, opts)
	for _, f := range setup {
		f(st)
	}
	return st
}

func TestRowsSnapshotThenChanges(t *testing.T) {
	node := nodeWith(t, Options{})
	put(t, node, "s", "a", "1")
	put(t, node, "s", "b", "1")
	put(t, node, "other", "x", "1")
	p := newPair(t, node)
	s := subscribe(t, p.cl, "s", nil)
	var m mirror
	m.sync(t, s)
	if m.resets != 1 || len(m.rows) != 2 {
		t.Fatalf("snapshot: resets %d rows %v", m.resets, m.rows)
	}
	put(t, node, "s", "a", "2")
	del(t, node, "s", "b")
	for m.rows["a"] != "2" || len(m.rows) != 1 {
		m.apply(next(t, s))
	}
}

func TestRowsResumeSendsOnlyChanges(t *testing.T) {
	node := nodeWith(t, Options{})
	put(t, node, "s", "a", "1", "b", "1")
	p := newPair(t, node)
	s := subscribe(t, p.cl, "s", nil)
	var m mirror
	m.sync(t, s)
	_ = s.Close()
	put(t, node, "s", "c", "1")
	del(t, node, "s", "a")
	s = subscribe(t, p.cl, "s", m.cursor)
	b := next(t, s)
	m.apply(b)
	if b.Reset || len(b.Rows) != 2 || !b.Synced {
		t.Fatalf("resume batch %+v", b)
	}
	if len(m.rows) != 2 || m.rows["b"] != "1" || m.rows["c"] != "1" {
		t.Fatalf("rows %v", m.rows)
	}
}

func TestRowsResetWhenDeletionsCompacted(t *testing.T) {
	node := nodeWith(t, Options{Collections: []Collection{{Name: "s", Mode: Owned, Access: Members, Tombstones: 1}}})
	put(t, node, "s", "a", "1", "b", "1")
	p := newPair(t, node)
	s := subscribe(t, p.cl, "s", nil)
	var m mirror
	m.sync(t, s)
	_ = s.Close()
	del(t, node, "s", "a")
	del(t, node, "s", "b") // drops a's tombstone
	put(t, node, "s", "c", "1")
	s = subscribe(t, p.cl, "s", m.cursor)
	m.sync(t, s)
	if m.resets != 2 || len(m.rows) != 1 || m.rows["c"] != "1" {
		t.Fatalf("resets %d rows %v", m.resets, m.rows)
	}
}

func TestRowsResetOnUnknownEpoch(t *testing.T) {
	node := nodeWith(t, Options{})
	put(t, node, "s", "a", "1")
	p := newPair(t, node)
	s := subscribe(t, p.cl, "s", &Cursor{Epoch: [16]byte{9}, Seq: 1})
	if b := next(t, s); !b.Reset || len(b.Rows) != 1 {
		t.Fatalf("batch %+v", b)
	}
}

func TestSlowSubscriberGetsLatestVersionOnly(t *testing.T) {
	node := nodeWith(t, Options{})
	big := func(c byte) string { return strings.Repeat(string(c), 512<<10) }
	put(t, node, "s", "big", big('x'))
	p := newPair(t, node)
	s := subscribe(t, p.cl, "s", nil)
	// Not reading: the stream fills after a couple of values.
	const updates = 200
	for i := range updates {
		put(t, node, "s", "big", big(byte('a'+i%26)))
	}
	last := big(byte('a' + (updates-1)%26))
	var m mirror
	batches := 0
	for m.rows["big"] != last {
		m.apply(next(t, s))
		batches++
	}
	if batches > 10 {
		t.Fatalf("%d batches for %d updates: versions were queued, not coalesced", batches, updates)
	}
}

func TestClosingSubscriptionStopsIt(t *testing.T) {
	node := nodeWith(t, Options{})
	p := newPair(t, node)
	big := strings.Repeat("x", 512<<10)
	put(t, node, "s", "big", big)
	time.Sleep(50 * time.Millisecond)
	before := runtime.NumGoroutine()
	for range 5 {
		idle := subscribe(t, p.cl, "empty", nil)
		next(t, idle)
		full := subscribe(t, p.cl, "s", nil)
		put(t, node, "s", "big", strings.Repeat("y", 512<<10))
		put(t, node, "s", "big", strings.Repeat("z", 512<<10))
		_ = idle.Close()
		_ = full.Close()
	}
	waitFor(t, func() bool { return runtime.NumGoroutine() <= before })
}

func TestCommandWakesSubscribers(t *testing.T) {
	node := nodeWith(t, Options{Collections: []Collection{{Name: "counter", Mode: Owned, Access: Members}}}, counterCommands(new(int32)))
	p := newPair(t, node)
	s := subscribe(t, p.cl, "counter", nil)
	var m mirror
	m.sync(t, s)
	if err := p.cl.Command(testCtx(t), newID(), "incr", nil); err != nil {
		t.Fatal(err)
	}
	for m.rows["n"] != "\x01" {
		m.apply(next(t, s))
	}
}

// A reset that a deletion and a compaction overtake starts again, so the
// reader drops the row it was sent earlier in it.
func TestResetRestartsWhenFloorPassesItsCursor(t *testing.T) {
	st := openState(t, Options{Collections: []Collection{{Name: "s", Mode: Owned, Access: Members, Tombstones: 1}}, Limits: Limits{PageEntries: 1}})
	put(t, st, "s", "a", "1")
	put(t, st, "s", "b", "1")
	w, err := st.Watch(testCtx(t), "s", nil)
	if err != nil {
		t.Fatal(err)
	}
	var m mirror
	b := next(t, w)
	m.apply(b)
	if !b.Reset || rowsOf(b) != "a=1" || b.Synced {
		t.Fatalf("first page %+v", b)
	}
	// a is deleted, and its tombstone compacted by b's deletion and c's.
	del(t, st, "s", "a")
	put(t, st, "s", "c", "1")
	del(t, st, "s", "c")
	m.sync(t, w)
	if m.resets != 2 || len(m.rows) != 1 || m.rows["b"] != "1" {
		t.Fatalf("resets %d, rows %v", m.resets, m.rows)
	}
}

// A reader resuming past the floor resets.
func TestResumeResetsWhenFloorPasses(t *testing.T) {
	st := openState(t, Options{Collections: []Collection{{Name: "s", Mode: Owned, Access: Members, Tombstones: 1}}})
	put(t, st, "s", "a", "1", "b", "1")
	w, _ := st.Watch(testCtx(t), "s", nil)
	var m mirror
	m.sync(t, w)
	_ = w.Close()
	del(t, st, "s", "a")
	del(t, st, "s", "b")
	w, _ = st.Watch(testCtx(t), "s", m.cursor)
	m.sync(t, w)
	if m.resets != 2 || len(m.rows) != 0 {
		t.Fatalf("resets %d rows %v", m.resets, m.rows)
	}
}

// TombstonesCompactByCount: a collection keeps at most Tombstones
// tombstones, raising its floor past those dropped, and the compaction
// commits with the write that caused it: a page never shows more.
func TestCompactionCommitsWithWrite(t *testing.T) {
	st := openState(t, Options{Collections: []Collection{{Name: "s", Mode: Owned, Access: Members, Tombstones: 2}}})
	for _, id := range []string{"a", "b", "c", "d"} {
		put(t, st, "s", id, "1")
	}
	if err := st.Update(t.Context(), func(tx Tx) error {
		for _, id := range []string{"a", "b", "c", "d"} {
			if err := tx.Delete("s", id); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	p, err := st.Read(t.Context(), "s", 0, 100, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Rows) != 2 || p.Rows[0].ID != "c" || p.Floor == 0 {
		t.Fatalf("page %+v", p)
	}
}

func newID() [16]byte {
	return randomEpoch()
}

// raw opens a stream of the service from a to b's State and sends env.
func raw(t *testing.T, a, b *device, env *statepb.Envelope) *conv {
	t.Helper()
	c, ok := a.st.connTo(b.key.Public)
	if !ok {
		t.Fatal("not connected")
	}
	st, err := c.OpenExtensionStream(testCtx(t), DefaultService)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Reset(keywire.CodeCancel) })
	x := newConv(st, 1<<24, statewire.NewDecoder(statewire.Counts{PageEntries: 65536, MaxCollections: 1024}))
	if env != nil {
		if err := x.w.Write(env); err != nil {
			t.Fatal(err)
		}
	}
	return x
}

// resetCode waits for x's stream to be reset by the peer, and returns its
// code, or -1 for anything else.
func resetCode(t *testing.T, x *conv) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	defer context.AfterFunc(ctx, func() { x.st.Reset(keywire.CodeCancel) })()
	for {
		_, _, err := x.r.Read()
		if err == nil {
			continue
		}
		var reset *keywire.ResetError
		if errors.Is(err, io.EOF) {
			// The peer closed its side: its reset shows on a write.
			for ctx.Err() == nil {
				if _, err := x.st.Write([]byte{0}); errors.As(err, &reset) && reset.Remote {
					return int(reset.Code)
				} else if err != nil {
					t.Logf("not a reset: %v", err)
					return -1
				}
				time.Sleep(5 * time.Millisecond)
			}
			return -1
		}
		if errors.As(err, &reset) && reset.Remote {
			return int(reset.Code)
		}
		t.Logf("not a reset: %v", err)
		return -1
	}
}

// epochStore is a Store whose rows come under another epoch once swapped,
// as a store restored under a running State's reader.
type epochStore struct {
	Store
	swapped atomic.Bool
}

func (e *epochStore) ReadRows(ctx context.Context, collection string, after uint64, limit, maxBytes int) (Page, error) {
	p, err := e.Store.ReadRows(ctx, collection, after, limit, maxBytes)
	if e.swapped.Load() {
		p.Epoch[0] ^= 0xff
	}
	return p, err
}

// ResetRestartsOnEpochChange: a reset whose pages come under another
// epoch partway starts again from the first page of the new one.
func TestResetRestartsOnEpochChange(t *testing.T) {
	store := &epochStore{Store: memStore(t)}
	st := openState(t, Options{Store: store, Collections: []Collection{{Name: "s", Mode: Owned, Access: Members}}, Limits: Limits{PageEntries: 1}})
	put(t, st, "s", "a", "1")
	put(t, st, "s", "b", "1")
	w, err := st.Watch(testCtx(t), "s", nil)
	if err != nil {
		t.Fatal(err)
	}
	var m mirror
	b := next(t, w)
	m.apply(b)
	if !b.Reset || rowsOf(b) != "a=1" || b.Synced {
		t.Fatalf("first page %+v", b)
	}
	store.swapped.Store(true)
	b = next(t, w)
	m.apply(b)
	if !b.Reset || rowsOf(b) != "a=1" {
		t.Fatalf("the page after the epoch changed: %+v", b)
	}
	m.sync(t, w)
	if m.resets != 2 || len(m.rows) != 2 {
		t.Fatalf("resets %d, rows %v", m.resets, m.rows)
	}
}

// wakers is how many keys the State holds a wake channel for.
func wakers(s *State) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.wake)
}

// Subscriptions that end leave no wake channel behind, however many
// distinct collections of a prefix they named.
func TestEndedSubscriptionsHoldNoWake(t *testing.T) {
	node := nodeWith(t, Options{Collections: []Collection{{Name: "p/", Mode: Owned, Access: Members, Prefix: true}}})
	p := newPair(t, node)
	for i := range 50 {
		s := subscribe(t, p.cl, fmt.Sprintf("p/%d", i), nil)
		if b := next(t, s); !b.Synced {
			t.Fatalf("first batch %+v", b)
		}
		_ = s.Close()
	}
	waitFor(t, func() bool { return wakers(node) == 0 })
}

// Closing a local subscription ends a Next waiting on it.
func TestWatchCloseEndsNext(t *testing.T) {
	node := nodeWith(t, Options{})
	w, err := node.Watch(testCtx(t), "s", nil)
	if err != nil {
		t.Fatal(err)
	}
	next(t, w)
	done := make(chan error, 1)
	go func() {
		_, err := w.Next(context.Background())
		done <- err
	}()
	waitFor(t, func() bool { return wakers(node) == 1 })
	_ = w.Close()
	if err := wait(t, done); !errors.Is(err, ErrClosed) {
		t.Fatalf("Next after Close: %v", err)
	}
	if n := wakers(node); n != 0 {
		t.Fatalf("%d wake channels left", n)
	}
}
