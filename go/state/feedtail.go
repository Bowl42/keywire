package state

import "sync"

// The tails of the feeds followed: what an update committed last, kept in
// memory so that subscribers at a feed's head are woken and served
// without reading the store each (spec/state.md, 2.10). Fixed bounds:
// at most tailFeeds feeds, each the last tailEntries entries and
// tailBytes of their data; 16 MiB in all.
const (
	tailFeeds   = 64
	tailEntries = 256
	tailBytes   = 256 << 10
)

// feedTail is the committed end of one feed: its meta, and its last
// entries, contiguous up to the head, possibly none.
type feedTail struct {
	subs    int
	valid   bool // set by the first commit seen after it was made
	meta    FeedMeta
	entries []FeedEntry
	bytes   int
}

// tails are a State's feed tails, one for each feed some subscription
// follows, as room allows.
type tails struct {
	mu sync.RWMutex
	m  map[string]*feedTail
}

// follow counts a subscription of feed; the release it returns ends it.
// A feed past tailFeeds has no tail: its subscribers read the store.
func (ts *tails) follow(feed string) func() {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	t := ts.m[feed]
	if t == nil {
		if len(ts.m) >= tailFeeds {
			return noRelease
		}
		if ts.m == nil {
			ts.m = map[string]*feedTail{}
		}
		t = &feedTail{}
		ts.m[feed] = t
	}
	t.subs++
	return func() {
		ts.mu.Lock()
		defer ts.mu.Unlock()
		if t.subs--; t.subs == 0 && ts.m[feed] == t {
			delete(ts.m, feed)
		}
	}
}

// committed records what an update committed of feed: its meta after
// the update, held or not, and the entries it appended, ascending. The
// caller holds the State's update lock, and calls it before waking the
// feed's subscribers.
func (ts *tails) committed(feed string, m FeedMeta, held bool, appended []FeedEntry) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	t := ts.m[feed]
	if t == nil {
		return
	}
	if !held {
		m, appended = FeedMeta{Start: 1}, nil
	}
	// Entries carry on from what is held only within one life of the feed
	// and with no gap.
	if !t.valid || t.meta.Nonce != m.Nonce || len(appended) > 0 && appended[0].Seq != t.meta.Head+1 {
		clear(t.entries)
		t.entries, t.bytes = nil, 0
	}
	t.valid, t.meta = true, m
	for _, e := range appended {
		if len(e.Data) > tailBytes {
			clear(t.entries)
			t.entries, t.bytes = nil, 0
			continue
		}
		t.entries = append(t.entries, e)
		t.bytes += len(e.Data)
	}
	drop := 0
	for drop < len(t.entries) && (t.entries[drop].Seq < m.Start || len(t.entries)-drop > tailEntries || t.bytes > tailBytes) {
		t.bytes -= len(t.entries[drop].Data)
		drop++
	}
	if drop > 0 {
		clear(t.entries[:drop])
		t.entries = t.entries[drop:]
	}
}

// page is the page of feed after after from its tail, as the store would
// read it now, if the tail holds all of it.
func (ts *tails) page(feed string, after uint64, limit, maxBytes int) (FeedPage, bool) {
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	t := ts.m[feed]
	if t == nil || !t.valid {
		return FeedPage{}, false
	}
	first := t.meta.Head + 1 - uint64(len(t.entries))
	from := max(after+1, t.meta.Start)
	if from < first {
		return FeedPage{}, false
	}
	p := FeedPage{FeedMeta: t.meta}
	if from > t.meta.Head {
		return p, true
	}
	size := 0
	for _, e := range t.entries[from-first:] {
		if len(p.Entries) == limit || len(p.Entries) > 0 && size+len(e.Data) > maxBytes {
			break
		}
		p.Entries = append(p.Entries, e)
		size += len(e.Data)
	}
	return p, true
}
