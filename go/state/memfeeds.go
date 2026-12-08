package state

import (
	"context"
	"sort"
)

var (
	_ FeedStore   = (*MemStore)(nil)
	_ FeedStoreTx = (*memTx)(nil)
)

// memFeed is a feed a memState holds: entries[i] has Seq Start+i.
type memFeed struct {
	meta    FeedMeta
	entries []FeedEntry
	size    int
}

// txFeed is a feed as a transaction changes it.
type txFeed struct {
	meta FeedMeta
	held bool
	// fresh: the committed feed was dropped, so none of its entries is
	// kept; only added ones are.
	fresh bool
	added []FeedEntry
}

// ReadFeed reads feed from one committed snapshot.
func (m *MemStore) ReadFeed(_ context.Context, feed string, after uint64, limit, maxBytes int) (FeedPage, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	f := m.s.feeds[feed]
	if f == nil {
		return FeedPage{FeedMeta: FeedMeta{Start: 1}}, nil
	}
	page := FeedPage{FeedMeta: f.meta}
	from := max(after+1, f.meta.Start)
	if from > f.meta.Head {
		return page, nil
	}
	size := 0
	for _, e := range f.entries[from-f.meta.Start:] {
		if len(page.Entries) == limit || len(page.Entries) > 0 && size+len(e.Data) > maxBytes {
			break
		}
		page.Entries = append(page.Entries, e)
		size += len(e.Data)
	}
	return page, nil
}

// feed is feed as the transaction sees it, staged for change.
func (t *memTx) feed(name string) *txFeed {
	if tf := t.feeds[name]; tf != nil {
		return tf
	}
	tf := &txFeed{meta: FeedMeta{Start: 1}}
	unlock := t.rlock()
	if f := t.s.feeds[name]; f != nil {
		tf.meta, tf.held = f.meta, true
	}
	unlock()
	if t.feeds == nil {
		t.feeds = map[string]*txFeed{}
	}
	t.feeds[name] = tf
	return tf
}

func (t *memTx) AppendFeed(feed string, data []byte, nowMs uint64) (FeedEntry, error) {
	tf := t.feed(feed)
	rows, size := t.rows+1, t.size+len(data)
	if rows > t.s.limits.Rows || size > t.s.limits.Bytes || tf.meta.Head == maxVersion {
		return FeedEntry{}, ErrFull
	}
	if !tf.held {
		if t.collCount() >= t.s.limits.Collections {
			return FeedEntry{}, ErrFull
		}
		tf.held, tf.meta = true, FeedMeta{Nonce: randomEpoch(), Start: 1}
		t.nFeeds++
	}
	e := FeedEntry{Seq: tf.meta.Head + 1, TimeMs: max(nowMs, tf.meta.LastMs), Data: data}
	tf.meta.Head, tf.meta.LastMs = e.Seq, e.TimeMs
	tf.added = append(tf.added, e)
	t.rows, t.size = rows, size
	return e, nil
}

// entry is the entry of seq as of the transaction, which holds it.
func (t *memTx) entry(name string, tf *txFeed, seq uint64) FeedEntry {
	if n := len(tf.added); n > 0 && tf.added[0].Seq <= seq {
		return tf.added[seq-tf.added[0].Seq]
	}
	defer t.rlock()()
	f := t.s.feeds[name]
	return f.entries[seq-f.meta.Start]
}

func (t *memTx) TrimFeed(feed string, before, beforeMs uint64) (int, error) {
	tf := t.feed(feed)
	if !tf.held {
		return 0, nil
	}
	n := 0
	for tf.meta.Start <= tf.meta.Head {
		e := t.entry(feed, tf, tf.meta.Start)
		if e.Seq >= before && e.TimeMs >= beforeMs {
			break
		}
		t.rows--
		t.size -= len(e.Data)
		tf.meta.Start++
		n++
	}
	if k := len(tf.added); k > 0 && tf.added[0].Seq < tf.meta.Start {
		drop := min(uint64(k), tf.meta.Start-tf.added[0].Seq)
		clear(tf.added[:drop])
		tf.added = tf.added[drop:]
	}
	return n, nil
}

func (t *memTx) DropFeed(feed string) error {
	tf := t.feed(feed)
	if !tf.held {
		return nil
	}
	for _, e := range tf.added {
		t.rows--
		t.size -= len(e.Data)
	}
	unlock := t.rlock()
	if f := t.s.feeds[feed]; f != nil && !tf.fresh {
		for _, e := range f.entries {
			if e.Seq >= tf.meta.Start {
				t.rows--
				t.size -= len(e.Data)
			}
		}
	}
	unlock()
	*tf = txFeed{meta: FeedMeta{Start: 1}, fresh: true}
	t.nFeeds--
	return nil
}

func (t *memTx) FeedMeta(feed string) (FeedMeta, bool, error) {
	tf := t.feed(feed)
	return tf.meta, tf.held, nil
}

func (t *memTx) Feeds(after string, limit int) ([]string, error) {
	held := map[string]bool{}
	unlock := t.rlock()
	for name := range t.s.feeds {
		held[name] = true
	}
	unlock()
	for name, tf := range t.feeds {
		held[name] = tf.held
	}
	var names []string
	for name, ok := range held {
		if ok && name > after {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) > limit {
		names = names[:limit]
	}
	return names, nil
}

// applyFeeds commits t's feeds into s; it cannot fail.
func (s *memState) applyFeeds(t *memTx) {
	for name, tf := range t.feeds {
		f := s.feeds[name]
		if !tf.held {
			delete(s.feeds, name)
			continue
		}
		if f == nil || tf.fresh || f.meta.Nonce != tf.meta.Nonce {
			f = &memFeed{}
			s.feeds[name] = f
		}
		if f.meta.Start < tf.meta.Start && len(f.entries) > 0 {
			drop := min(uint64(len(f.entries)), tf.meta.Start-f.meta.Start)
			for _, e := range f.entries[:drop] {
				f.size -= len(e.Data)
			}
			clear(f.entries[:drop])
			f.entries = f.entries[drop:]
			if len(f.entries) == 0 {
				f.entries = nil
			}
		}
		for _, e := range tf.added {
			f.entries = append(f.entries, e)
			f.size += len(e.Data)
		}
		f.meta = tf.meta
	}
}
