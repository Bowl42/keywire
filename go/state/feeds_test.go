package state

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/statepb"
)

var events = Feed{Name: "events", Access: Members}

// feedState is a Node's State keeping fs in a MemStore.
func feedState(t testing.TB, opts Options, fs ...Feed) *State {
	t.Helper()
	opts.Collections = append(opts.Collections, owned)
	opts.Feeds = fs
	return openState(t, opts)
}

func appendTo(t testing.TB, s *State, feed string, data ...string) []FeedEntry {
	t.Helper()
	var out []FeedEntry
	if err := s.Update(context.Background(), func(tx Tx) error {
		for _, d := range data {
			e, err := tx.Append(feed, []byte(d))
			if err != nil {
				return err
			}
			out = append(out, e)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func nextFeed(t testing.TB, fs *FeedSubscription) FeedBatch {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b, err := fs.Next(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// entriesOf are a batch's entries as seq=data.
func entriesOf(b FeedBatch) string {
	var parts []string
	for _, e := range b.Entries {
		parts = append(parts, fmt.Sprintf("%d=%s", e.Seq, e.Data))
	}
	return strings.Join(parts, " ")
}

// An entry appended in an update commits with its rows or not at all,
// in a command handler as in Update: a rollback or a rejection leaves no
// entry and no row, and takes no sequence number.
func TestFeedAppendCommitsWithItsTransaction(t *testing.T) {
	s := feedState(t, Options{}, events)
	errBoom := errors.New("boom")
	err := s.Update(t.Context(), func(tx Tx) error {
		if err := tx.Put("tasks", "a", []byte("1")); err != nil {
			return err
		}
		if _, err := tx.Append("events", []byte("lost")); err != nil {
			return err
		}
		return errBoom
	})
	if !errors.Is(err, errBoom) {
		t.Fatal(err)
	}
	b, err := s.ReadFeed(t.Context(), "events", nil, 10)
	if err != nil || len(b.Entries) != 0 || b.Cursor.Seq != 0 {
		t.Fatalf("after a rollback: %+v %v", b, err)
	}
	if _, ok, _ := s.Get(t.Context(), "tasks", "a"); ok {
		t.Fatal("a row of a rolled back update")
	}
	if err := s.Handle("add", func(_ context.Context, c Call) error {
		if err := c.Tx.Put("tasks", string(c.Payload), c.Payload); err != nil {
			return err
		}
		if _, err := c.Tx.Append("events", c.Payload); err != nil {
			return err
		}
		if string(c.Payload) == "no" {
			return &Rejection{Code: "refused"}
		}
		return nil
	}, Members); err != nil {
		t.Fatal(err)
	}
	p := newPair(t, s)
	if err := p.cl.Command(t.Context(), [16]byte{1}, "add", []byte("no")); failureCode(err) != "" && !isRejection(err, "refused") {
		t.Fatal(err)
	}
	if err := p.cl.Command(t.Context(), [16]byte{2}, "add", []byte("yes")); err != nil {
		t.Fatal(err)
	}
	b, err = s.ReadFeed(t.Context(), "events", nil, 10)
	if err != nil || entriesOf(b) != "1=yes" {
		t.Fatalf("after a rejection and an acceptance: %q %v", entriesOf(b), err)
	}
	if _, ok, _ := s.Get(t.Context(), "tasks", "no"); ok {
		t.Fatal("a row of a rejected command")
	}
	// An entry too large, or a feed not declared, is refused.
	if err := s.Update(t.Context(), func(tx Tx) error {
		_, err := tx.Append("events", make([]byte, s.limits.MaxValue+1))
		return err
	}); err == nil {
		t.Fatal("an entry past MaxValue was appended")
	}
	if err := s.Update(t.Context(), func(tx Tx) error {
		_, err := tx.Append("nothing", nil)
		return err
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a feed not declared: %v", err)
	}
}

func isRejection(err error, code string) bool {
	var r *Rejection
	return errors.As(err, &r) && r.Code == code
}

// A subscriber is sent what was appended before it subscribed, then each
// append as it commits, pushed, with no polling; a time and a sequence
// number with each entry.
func TestFeedSubscriptionIsPushed(t *testing.T) {
	now := time.UnixMilli(1_000_000)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	s := feedState(t, Options{Now: clock}, events)
	appendTo(t, s, "events", "a", "b")
	p := newPair(t, s)
	fs, err := p.cl.SubscribeFeed(t.Context(), "events", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fs.Close() }()
	b := nextFeed(t, fs)
	if !b.Reset || !b.Synced || entriesOf(b) != "1=a 2=b" || b.Cursor.Seq != 2 || b.Entries[0].TimeMs != 1_000_000 {
		t.Fatalf("first batch %+v", b)
	}
	mu.Lock()
	now = now.Add(time.Second)
	mu.Unlock()
	appendTo(t, s, "events", "c")
	b = nextFeed(t, fs)
	if b.Reset || !b.Synced || entriesOf(b) != "3=c" || b.Entries[0].TimeMs != 1_001_000 {
		t.Fatalf("pushed %+v", b)
	}
	// A read from a cursor reads the same.
	r, err := p.cl.ReadFeed(t.Context(), "events", &FeedCursor{Epoch: b.Cursor.Epoch, Seq: 1}, 10)
	if err != nil || r.Reset || entriesOf(r) != "2=b 3=c" || !r.Synced {
		t.Fatalf("read %+v %v", r, err)
	}
}

// A subscription resumes from its cursor on a new connection: it is sent
// only what it has not read, with no reset; a cursor of a dropped feed
// resets.
func TestFeedResumesAcrossReconnect(t *testing.T) {
	s := feedState(t, Options{}, events)
	w := newWorld(t)
	node := w.start(w.owner("Node"), s)
	mk := w.member("Phone")
	m1 := w.start(mk, openState(t, Options{}))
	connect(t, m1, node)
	fs, err := client(t, m1, node).SubscribeFeed(t.Context(), "events", nil)
	if err != nil {
		t.Fatal(err)
	}
	appendTo(t, s, "events", "a")
	var cur FeedCursor
	for cur.Seq < 1 {
		cur = nextFeed(t, fs).Cursor
	}
	// The member goes away; entries come meanwhile; it comes back as a new
	// device process with the same key.
	_ = m1.net.Close()
	appendTo(t, s, "events", "b", "c")
	m2 := w.start(mk, openState(t, Options{}))
	connect(t, m2, node)
	fs, err = client(t, m2, node).SubscribeFeed(t.Context(), "events", &cur)
	if err != nil {
		t.Fatal(err)
	}
	b := nextFeed(t, fs)
	if b.Reset || b.Missed != 0 || entriesOf(b) != "2=b 3=c" || !b.Synced {
		t.Fatalf("resumed %+v", b)
	}
	if got, ok := fs.Cursor(); !ok || got.Seq != 3 || got.Epoch != cur.Epoch {
		t.Fatalf("cursor %+v", got)
	}
	// Dropped and written again, the feed is another: the reader resets.
	if err := s.Update(t.Context(), func(tx Tx) error { return tx.DropFeed("events") }); err != nil {
		t.Fatal(err)
	}
	appendTo(t, s, "events", "new")
	b = nextFeed(t, fs)
	for len(b.Entries) == 0 {
		b = nextFeed(t, fs)
	}
	if !b.Reset || entriesOf(b) != "1=new" || b.Cursor.Epoch == cur.Epoch {
		t.Fatalf("after a drop %+v", b)
	}
}

// The head an update reads beside its rows is where a reader resumes to
// be sent exactly what commits after them: a feed not held is at 0 under
// the epoch a read names it by, and an update sees its own appends.
func TestFeedHeadInTheTransaction(t *testing.T) {
	s := feedState(t, Options{}, events)
	head := func(tx Tx) FeedCursor {
		t.Helper()
		c, err := tx.FeedHead("events")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	var empty FeedCursor
	if err := s.Update(t.Context(), func(tx Tx) error { empty = head(tx); return nil }); err != nil {
		t.Fatal(err)
	}
	b, err := s.ReadFeed(t.Context(), "events", nil, 10)
	if err != nil || empty.Seq != 0 || empty.Epoch != b.Cursor.Epoch {
		t.Fatalf("head of a feed not held %+v, read %+v %v", empty, b, err)
	}
	appendTo(t, s, "events", "a", "b")
	var at FeedCursor
	if err := s.Update(t.Context(), func(tx Tx) error {
		if err := tx.Put("tasks", "x", []byte("1")); err != nil {
			return err
		}
		at = head(tx)
		e, err := tx.Append("events", []byte("c"))
		if err != nil {
			return err
		}
		if own := head(tx); own.Seq != e.Seq || own.Epoch != at.Epoch {
			return fmt.Errorf("own append unseen: %+v after %+v", own, e)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if at.Seq != 2 || at.Epoch == empty.Epoch {
		t.Fatalf("head %+v", at)
	}
	appendTo(t, s, "events", "d")
	p := newPair(t, s)
	fs, err := p.cl.SubscribeFeed(t.Context(), "events", &at)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fs.Close() }()
	if b := nextFeed(t, fs); b.Reset || b.Missed != 0 || entriesOf(b) != "3=c 4=d" || !b.Synced {
		t.Fatalf("from the head %+v", b)
	}
	if err := s.Update(t.Context(), func(tx Tx) error {
		_, err := tx.FeedHead("nope")
		return err
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("undeclared feed: %v", err)
	}
}

// A reader whose cursor fell below the feed's start, by count or by age,
// is told how many entries it missed and goes on from the start, never
// silently.
func TestFeedReaderBelowTheStartIsTold(t *testing.T) {
	now := time.UnixMilli(5_000_000)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	s := feedState(t, Options{Now: clock}, Feed{Name: "events", Access: Members, MaxEntries: 3, MaxAge: time.Minute})
	appendTo(t, s, "events", "1", "2")
	b, err := s.ReadFeed(t.Context(), "events", nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	reader := FeedCursor{Epoch: b.Cursor.Epoch, Seq: 1}
	appendTo(t, s, "events", "3", "4", "5", "6")
	p := newPair(t, s)
	fs, err := p.cl.SubscribeFeed(t.Context(), "events", &reader)
	if err != nil {
		t.Fatal(err)
	}
	b = nextFeed(t, fs)
	if b.Reset || b.Missed != 2 || entriesOf(b) != "4=4 5=5 6=6" {
		t.Fatalf("below the start by count: %+v", b)
	}
	_ = fs.Close()
	// By age: the sweep drops what passed MaxAge.
	mu.Lock()
	now = now.Add(2 * time.Minute)
	mu.Unlock()
	appendTo(t, s, "events", "7")
	if err := s.sweepOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	b, err = p.cl.ReadFeed(t.Context(), "events", &b.Cursor, 10)
	if err != nil || b.Missed != 0 || entriesOf(b) != "7=7" {
		t.Fatalf("after the head: %+v %v", b, err)
	}
	mu.Lock()
	now = now.Add(2 * time.Minute)
	mu.Unlock()
	appendTo(t, s, "events", "8")
	b, err = p.cl.ReadFeed(t.Context(), "events", &FeedCursor{Epoch: reader.Epoch, Seq: 6}, 10)
	if err != nil || b.Missed != 1 || entriesOf(b) != "8=8" {
		t.Fatalf("below the start by age: %+v %v", b, err)
	}
	// A quiet feed ages out by the sweep alone.
	mu.Lock()
	now = now.Add(2 * time.Minute)
	mu.Unlock()
	if err := s.sweepOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	b, err = s.ReadFeed(t.Context(), "events", &FeedCursor{Epoch: reader.Epoch, Seq: 6}, 10)
	if err != nil || b.Missed != 2 || len(b.Entries) != 0 || b.Cursor.Seq != 8 || !b.Synced {
		t.Fatalf("swept whole: %+v %v", b, err)
	}
}

// The filter decides each entry for each reader on the Node: a reader is
// never sent an entry it refuses, whether it follows the feed or reads
// it, and learns of a withheld entry only that its cursor passed it.
// Access and Authorize refuse a reader the feed whole.
func TestFeedFilterWithholdsEntries(t *testing.T) {
	w := newWorld(t)
	nk, ak, bk, gk := w.owner("Node"), w.member("A"), w.member("B"), w.member("Other")
	var asked atomic.Int64
	filter := func(peer keywire.Peer, feed string, e FeedEntry) bool {
		asked.Add(1)
		to, _, _ := strings.Cut(string(e.Data), ":")
		return to == "all" || to == "a" && peer.Key == ak.Public || to == "b" && peer.Key == bk.Public
	}
	s := feedState(t, Options{Authorize: func(_ context.Context, r AuthRequest) error {
		if r.Peer.Key == gk.Public && (r.Kind == KindSubscribeFeed || r.Kind == KindReadFeed) {
			return errors.New("not this one")
		}
		return nil
	}}, Feed{Name: "events", Access: Members, Filter: filter}, Feed{Name: "nodes", Access: Nodes})
	node := w.start(nk, s)
	a, b, other := w.start(ak, openState(t, Options{})), w.start(bk, openState(t, Options{})), w.start(gk, openState(t, Options{}))
	for _, d := range []*device{a, b, other} {
		connect(t, d, node)
	}
	appendTo(t, s, "events", "a:1", "b:2", "all:3")
	fa, err := client(t, a, node).SubscribeFeed(t.Context(), "events", nil)
	if err != nil {
		t.Fatal(err)
	}
	fb, err := client(t, b, node).SubscribeFeed(t.Context(), "events", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := nextFeed(t, fa); entriesOf(got) != "1=a:1 3=all:3" || got.Cursor.Seq != 3 {
		t.Fatalf("a's first %+v", got)
	}
	if got := nextFeed(t, fb); entriesOf(got) != "2=b:2 3=all:3" || got.Cursor.Seq != 3 {
		t.Fatalf("b's first %+v", got)
	}
	// Entries for b only are not sent to a at all, nor is a told when
	// they come: a's next batch is the next entry it may see.
	appendTo(t, s, "events", "b:4", "b:5")
	appendTo(t, s, "events", "a:6")
	if got := nextFeed(t, fa); entriesOf(got) != "6=a:6" || got.Cursor.Seq != 6 {
		t.Fatalf("a after b's entries %+v", got)
	}
	if got := nextFeed(t, fb); entriesOf(got) != "4=b:4 5=b:5" {
		t.Fatalf("b's %+v", got)
	}
	r, err := client(t, b, node).ReadFeed(t.Context(), "events", nil, 10)
	if err != nil || entriesOf(r) != "2=b:2 3=all:3 4=b:4 5=b:5" || r.Cursor.Seq != 6 || !r.Synced {
		t.Fatalf("b's read %+v %v", r, err)
	}
	if asked.Load() == 0 {
		t.Fatal("the filter was never asked")
	}
	// Refused whole: by Authorize, by Access, and a feed not declared.
	cl := client(t, other, node)
	if _, err := cl.ReadFeed(t.Context(), "events", nil, 10); failureCode(err) != "forbidden" {
		t.Fatalf("refused by Authorize: %v", err)
	}
	fo, err := cl.SubscribeFeed(t.Context(), "events", nil)
	if err == nil {
		_, err = fo.Next(t.Context())
	}
	if failureCode(err) != "forbidden" {
		t.Fatalf("subscription refused by Authorize: %v", err)
	}
	if _, err := client(t, a, node).ReadFeed(t.Context(), "nodes", nil, 10); failureCode(err) != "forbidden" {
		t.Fatalf("refused by Access: %v", err)
	}
	if _, err := client(t, a, node).ReadFeed(t.Context(), "none", nil, 10); failureCode(err) != "not_found" {
		t.Fatalf("not declared: %v", err)
	}
}

// A subscriber that takes no batch is cut off once FeedStall passes, with
// an error it resumes from; appends never wait for it meanwhile.
func TestFeedSlowSubscriberIsCutOff(t *testing.T) {
	s := feedState(t, Options{FeedStall: time.Second}, events)
	appendTo(t, s, "events", "start")
	p := newPair(t, s)
	fs, err := p.cl.SubscribeFeed(t.Context(), "events", nil)
	if err != nil {
		t.Fatal(err)
	}
	first := nextFeed(t, fs)
	// The subscriber reads nothing more while far more than its stream
	// holds is appended.
	entry := strings.Repeat("x", 32<<10)
	started := time.Now()
	for i := range 256 {
		appendTo(t, s, "events", fmt.Sprintf("%03d%s", i, entry))
	}
	if d := time.Since(started); d > 5*time.Second {
		t.Fatalf("appends took %v beside a stalled subscriber", d)
	}
	time.Sleep(1500 * time.Millisecond)
	cur := first.Cursor
	for {
		b, err := fs.Next(t.Context())
		if err != nil {
			if !errors.Is(err, ErrFeedStalled) {
				t.Fatalf("cut off with %v", err)
			}
			break
		}
		cur = b.Cursor
	}
	// It resumes from where it was cut off, missing nothing.
	fs, err = p.cl.SubscribeFeed(t.Context(), "events", &cur)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fs.Close() }()
	for cur.Seq < 257 {
		b := nextFeed(t, fs)
		if b.Reset || b.Missed != 0 || len(b.Entries) == 0 || b.Entries[0].Seq != cur.Seq+1 {
			t.Fatalf("resumed at %d: reset %v missed %d first %d", cur.Seq, b.Reset, b.Missed, b.Entries[0].Seq)
		}
		cur = b.Cursor
	}
}

// A client connected only to Node A follows Node B's feed through A:
// the connection is forwarded by A and end to end with B, which alone
// keeps the feed and decides, by its filter, what the client sees.
func TestFeedThroughAForwardingNode(t *testing.T) {
	w := newWorld(t)
	ak, bk, mk := w.owner("A"), w.owner("B"), w.member("Phone")
	var seen sync.Map
	s := feedState(t, Options{}, Feed{Name: "events", Access: Members, Filter: func(peer keywire.Peer, _ string, e FeedEntry) bool {
		seen.Store(peer.Key, true)
		return !strings.HasPrefix(string(e.Data), "secret")
	}})
	a := w.start(ak, openState(t, Options{}))
	b := w.start(bk, s)
	m := w.start(mk, openState(t, Options{}))
	connect(t, a, b)
	connect(t, m, a)
	cl, err := NewClient(ForPeer(m.net, bk.Public), ClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	appendTo(t, s, "events", "one", "secret two")
	fs, err := cl.SubscribeFeed(t.Context(), "events", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fs.Close() }()
	if got := nextFeed(t, fs); entriesOf(got) != "1=one" || got.Cursor.Seq != 2 {
		t.Fatalf("first %+v", got)
	}
	if path := m.net.Path(bk.Public); path.Kind != "forwarded" || path.Via != ak.Public.String() {
		t.Fatalf("path %+v", path)
	}
	if _, ok := seen.Load(mk.Public); !ok {
		t.Fatal("B did not decide for the client itself")
	}
	appendTo(t, s, "events", "secret three", "four")
	if got := nextFeed(t, fs); entriesOf(got) != "4=four" {
		t.Fatalf("pushed through A %+v", got)
	}
	// A keeps no feed of its own and serves none.
	if _, err := client(t, m, a).ReadFeed(t.Context(), "events", nil, 10); failureCode(err) != "not_found" {
		t.Fatalf("A's feed: %v", err)
	}
}

// A Node of a release without feeds finds a feed request malformed and
// resets its stream, code 0: the client reports it as an error, not as a
// stall to resume from.
func TestFeedOfANodeWithoutFeeds(t *testing.T) {
	cl := fakeResponder(t, Limits{}, func(x *conv, _ *statepb.Envelope) { x.st.Reset(codeInvalid) })
	fs, err := cl.SubscribeFeed(t.Context(), "events", nil)
	if err == nil {
		_, err = fs.Next(t.Context())
	}
	var r *keywire.ResetError
	if !errors.As(err, &r) || r.Code != codeInvalid || errors.Is(err, ErrFeedStalled) {
		t.Fatalf("subscription: %v", err)
	}
	if _, err := cl.ReadFeed(t.Context(), "events", nil, 10); !errors.As(err, &r) || r.Code != codeInvalid {
		t.Fatalf("read: %v", err)
	}
}

// A feed declared on a store that keeps none, or malformed, fails Open.
func TestFeedDeclarations(t *testing.T) {
	if _, err := Open(t.Context(), Options{Store: storeWithoutFeeds{memStore(t)}, Feeds: []Feed{events}}); err == nil {
		t.Fatal("feeds on a store that keeps none")
	}
	for _, f := range []Feed{
		{Name: "x"},
		{Name: "x", Access: Members, MaxEntries: -1},
		{Name: "x", Access: Members, MaxAge: time.Millisecond},
		{Name: "", Access: Members},
	} {
		if _, err := Open(t.Context(), Options{Store: memStore(t), Feeds: []Feed{f}}); err == nil {
			t.Fatalf("feed %+v opened", f)
		}
	}
	if _, err := Open(t.Context(), Options{Store: memStore(t), Feeds: []Feed{events, events}}); err == nil {
		t.Fatal("a feed declared twice")
	}
}

// storeWithoutFeeds hides a store's feeds.
type storeWithoutFeeds struct{ Store }

// A feed's tail serves exactly what the store would: through appends
// past the tail's bounds, trims by count, drops and appends again, every
// page it holds equals the store's.
func TestFeedTailMatchesTheStore(t *testing.T) {
	s := feedState(t, Options{}, Feed{Name: "events", Access: Members, MaxEntries: 300})
	defer s.tails.follow("events")()
	fs := s.store.(FeedStore)
	check := func(step string) {
		t.Helper()
		head, err := fs.ReadFeed(t.Context(), "events", 0, 1, 1)
		if err != nil {
			t.Fatal(err)
		}
		served := 0
		for after := uint64(0); after <= head.Head+1; after++ {
			for _, limit := range []int{1, 7, 1024} {
				got, ok := s.tails.page("events", after, limit, 1000)
				if !ok {
					continue
				}
				served++
				want, err := fs.ReadFeed(t.Context(), "events", after, limit, 1000)
				if err != nil {
					t.Fatal(err)
				}
				if got.FeedMeta != want.FeedMeta || fmt.Sprint(got.Entries) != fmt.Sprint(want.Entries) {
					t.Fatalf("%s, after %d, limit %d: tail %+v, store %+v", step, after, limit, got, want)
				}
			}
		}
		if served == 0 {
			t.Fatalf("%s: the tail served nothing", step)
		}
	}
	for i := range 40 {
		var data []string
		for j := range 1 + i%13 {
			data = append(data, strings.Repeat("x", (i*j)%50))
		}
		appendTo(t, s, "events", data...)
		check(fmt.Sprintf("append %d", i))
	}
	if err := s.Update(t.Context(), func(tx Tx) error {
		if _, err := tx.Append("events", []byte("gone")); err != nil {
			return err
		}
		return tx.DropFeed("events")
	}); err != nil {
		t.Fatal(err)
	}
	check("dropped")
	if err := s.Update(t.Context(), func(tx Tx) error {
		if err := tx.DropFeed("events"); err != nil {
			return err
		}
		_, err := tx.Append("events", []byte("again"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	check("written again")
}

// A Node follows its own feed as a peer does: pushed in order as updates
// commit, nothing of an update rolled back, from a head read beside its
// rows exactly what followed them, and told what retention dropped past
// its cursor.
func TestFeedLocalSubscription(t *testing.T) {
	s := feedState(t, Options{}, Feed{Name: "events", Access: NoPeers, MaxEntries: 3})
	appendTo(t, s, "events", "a")
	fs, err := s.SubscribeFeed(t.Context(), "events", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fs.Close() }()
	if b := nextFeed(t, fs); !b.Reset || !b.Synced || entriesOf(b) != "1=a" {
		t.Fatalf("first batch %+v", b)
	}
	if err := s.Update(t.Context(), func(tx Tx) error {
		if _, err := tx.Append("events", []byte("lost")); err != nil {
			return err
		}
		return errors.New("roll back")
	}); err == nil {
		t.Fatal("rolled back update committed")
	}
	appendTo(t, s, "events", "b", "c")
	if b := nextFeed(t, fs); b.Reset || b.Missed != 0 || !b.Synced || entriesOf(b) != "2=b 3=c" {
		t.Fatalf("pushed %+v", b)
	}

	// State and head read at one point; appends come before the reader
	// subscribes and after.
	var at FeedCursor
	var row []byte
	if err := s.Update(t.Context(), func(tx Tx) error {
		if err := tx.Put("tasks", "x", []byte("1")); err != nil {
			return err
		}
		var err error
		if row, _, err = tx.Get("tasks", "x"); err != nil {
			return err
		}
		at, err = tx.FeedHead("events")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	appendTo(t, s, "events", "d")
	from, err := s.SubscribeFeed(t.Context(), "events", &at)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = from.Close() }()
	appendTo(t, s, "events", "e")
	var got []string
	for len(got) < 2 {
		b := nextFeed(t, from)
		if b.Reset || b.Missed != 0 {
			t.Fatalf("from the head %+v", b)
		}
		got = append(got, strings.Fields(entriesOf(b))...)
	}
	if string(row) != "1" || strings.Join(got, " ") != "4=d 5=e" {
		t.Fatalf("from the head %q", got)
	}

	// A cursor retention passed is told how far, then goes on from the
	// start.
	old, err := s.SubscribeFeed(t.Context(), "events", &FeedCursor{Epoch: at.Epoch, Seq: 1})
	if err != nil {
		t.Fatal(err)
	}
	if b := nextFeed(t, old); b.Reset || b.Missed != 1 || entriesOf(b) != "3=c 4=d 5=e" || !b.Synced {
		t.Fatalf("below the start %+v", b)
	}
	if c, ok := old.Cursor(); !ok || c.Seq != 5 {
		t.Fatalf("cursor %+v", c)
	}
	_ = old.Close()
	if _, err := old.Next(t.Context()); !errors.Is(err, ErrClosed) {
		t.Fatalf("Next after Close: %v", err)
	}

	if _, err := s.SubscribeFeed(t.Context(), "nope", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("undeclared feed: %v", err)
	}
}

// A local feed subscription ends with its context, a Next waiting
// included, and leaves no goroutine, wake channel or tail behind.
func TestFeedLocalSubscriptionEndsWithItsContext(t *testing.T) {
	s := feedState(t, Options{}, events)
	appendTo(t, s, "events", "a")
	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(t.Context())
	fs, err := s.SubscribeFeed(ctx, "events", nil)
	if err != nil {
		t.Fatal(err)
	}
	nextFeed(t, fs)
	done := make(chan error, 1)
	go func() {
		_, err := fs.Next(context.Background())
		done <- err
	}()
	waitFor(t, func() bool { return wakers(s) == 1 })
	cancel()
	if err := wait(t, done); !errors.Is(err, context.Canceled) {
		t.Fatalf("Next after cancel: %v", err)
	}
	if _, err := fs.Next(t.Context()); !errors.Is(err, context.Canceled) {
		t.Fatalf("Next after its end: %v", err)
	}
	waitFor(t, func() bool { return runtime.NumGoroutine() <= before })
	s.tails.mu.RLock()
	tails := len(s.tails.m)
	s.tails.mu.RUnlock()
	if n := wakers(s); n != 0 || tails != 0 {
		t.Fatalf("%d wake channels and %d tails left", n, tails)
	}
	// A context ended before Next is called ends it too.
	ctx, cancel = context.WithCancel(t.Context())
	fs, err = s.SubscribeFeed(ctx, "events", nil)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err := fs.Next(t.Context()); !errors.Is(err, context.Canceled) {
		t.Fatalf("Next after cancel: %v", err)
	}
	// A context ending while SubscribeFeed sets it up ends it cleanly.
	for range 200 {
		ctx, cancel := context.WithTimeout(t.Context(), time.Microsecond)
		if fs, err := s.SubscribeFeed(ctx, "events", nil); err == nil {
			_, _ = fs.Next(ctx)
			_ = fs.Close()
		}
		cancel()
	}
}
