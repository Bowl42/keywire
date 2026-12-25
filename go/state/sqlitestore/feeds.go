package sqlitestore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"math"

	"github.com/openvandra/keywire/go/observe"
	"github.com/openvandra/keywire/go/state"
)

var (
	_ state.FeedStore   = (*Store)(nil)
	_ state.FeedStoreTx = (*tx)(nil)
)

// feedSchema adds the feeds' tables, in schema 1: a store opened by a
// release without feeds keeps working, its counts including the entries.
const feedSchema = `
CREATE TABLE IF NOT EXISTS keywire_state_feeds (
	name TEXT PRIMARY KEY,
	nonce BLOB NOT NULL,
	start INTEGER NOT NULL,
	head INTEGER NOT NULL,
	last_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS keywire_state_entries (
	feed TEXT NOT NULL,
	seq INTEGER NOT NULL,
	time_ms INTEGER NOT NULL,
	data BLOB NOT NULL,
	PRIMARY KEY (feed, seq)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS keywire_state_entries_time ON keywire_state_entries (feed, time_ms);
`

// ReadFeed reads a bounded page of feed from a committed snapshot.
func (s *Store) ReadFeed(ctx context.Context, feed string, after uint64, limit, maxBytes int) (page state.FeedPage, err error) {
	if s.observer != nil {
		var end observe.EndFunc
		ctx, end = s.observer.Start(ctx, observe.Op{Name: "store.read", Attrs: []observe.Attr{observe.MS("op", "feed")}})
		defer func() {
			e := readEnd(err)
			e.Attrs = append(e.Attrs, observe.I("returned", int64(len(page.Entries))))
			end(e)
		}()
	}
	return s.readFeed(ctx, feed, after, limit, maxBytes)
}

// readFeed reads, in one read transaction, the feed's meta, then the
// sizes of at most limit entries, then only the page's entries.
func (s *Store) readFeed(ctx context.Context, feed string, after uint64, limit, maxBytes int) (state.FeedPage, error) {
	page := state.FeedPage{FeedMeta: state.FeedMeta{Start: 1}}
	if limit < 1 || after > math.MaxInt64 {
		return page, errors.New("keywire: sqlitestore ReadFeed takes a limit of at least 1 and a sequence number in range")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return page, err
	}
	defer func() { _ = tx.Rollback() }()
	meta, ok, err := scanFeed(tx.QueryRowContext(ctx, s.q(feedQuery), feed))
	if err != nil || !ok {
		return page, err
	}
	page.FeedMeta = meta
	from := max(after+1, meta.Start)
	if from > meta.Head {
		return page, nil
	}
	sizes, err := tx.QueryContext(ctx, s.q("SELECT length(data) FROM keywire_state_entries WHERE feed = ? AND seq >= ? ORDER BY seq LIMIT ?"), feed, int64(from), int64(limit))
	if err != nil {
		return page, err
	}
	n, total := 0, int64(0)
	for sizes.Next() {
		var size int64
		if err := sizes.Scan(&size); err != nil {
			_ = sizes.Close()
			return page, err
		}
		if n > 0 && total+size > int64(maxBytes) {
			break
		}
		total += size
		n++
	}
	if err := sizes.Close(); err != nil {
		return page, err
	}
	if n == 0 {
		return page, nil
	}
	rows, err := tx.QueryContext(ctx, s.q("SELECT seq, time_ms, data FROM keywire_state_entries WHERE feed = ? AND seq >= ? AND seq < ? ORDER BY seq"), feed, int64(from), int64(from)+int64(n))
	if err != nil {
		return page, err
	}
	defer func() { _ = rows.Close() }()
	page.Entries = make([]state.FeedEntry, 0, n)
	for rows.Next() {
		var seq, timeMs int64
		var data []byte
		if err := rows.Scan(&seq, &timeMs, &data); err != nil {
			return page, err
		}
		if data == nil {
			data = []byte{}
		}
		page.Entries = append(page.Entries, state.FeedEntry{Seq: uint64(seq), TimeMs: uint64(timeMs), Data: data})
	}
	if err := rows.Err(); err != nil {
		return page, err
	}
	for i, e := range page.Entries {
		if e.Seq != from+uint64(i) {
			return page, errors.New("keywire: sqlitestore found a feed with a gap")
		}
	}
	return page, nil
}

const feedQuery = "SELECT nonce, start, head, last_ms FROM keywire_state_feeds WHERE name = ?"

func scanFeed(sc scanner) (state.FeedMeta, bool, error) {
	var nonce []byte
	var start, head, last int64
	switch err := sc.Scan(&nonce, &start, &head, &last); {
	case errors.Is(err, sql.ErrNoRows):
		return state.FeedMeta{Start: 1}, false, nil
	case err != nil:
		return state.FeedMeta{}, false, err
	}
	if len(nonce) != 16 || start < 1 || head < 0 || start > head+1 || last < 0 {
		return state.FeedMeta{}, false, errors.New("keywire: sqlitestore found a bad feed")
	}
	return state.FeedMeta{Nonce: [16]byte(nonce), Start: uint64(start), Head: uint64(head), LastMs: uint64(last)}, true, nil
}

// txFeed is a feed's meta as an Update has it: read once, written once
// by save if changed.
type txFeed struct {
	meta        state.FeedMeta
	held, dirty bool
}

// feed is feed's meta as of the Update.
func (t *tx) feed(feed string) (*txFeed, error) {
	if f := t.feeds[feed]; f != nil {
		return f, nil
	}
	m, held, err := scanFeed(t.row(feedQuery, feed))
	if err != nil {
		return nil, err
	}
	if t.feeds == nil {
		t.feeds = map[string]*txFeed{}
	}
	f := &txFeed{meta: m, held: held}
	t.feeds[feed] = f
	return f, nil
}

// saveFeeds writes the metas the Update changed.
func (t *tx) saveFeeds() error {
	for name, f := range t.feeds {
		if !f.held || !f.dirty {
			continue
		}
		m := f.meta
		if _, err := t.exec("UPDATE keywire_state_feeds SET start = ?, head = ?, last_ms = ? WHERE name = ?", int64(m.Start), int64(m.Head), int64(m.LastMs), name); err != nil {
			return err
		}
		f.dirty = false
	}
	return nil
}

func (t *tx) FeedMeta(feed string) (state.FeedMeta, bool, error) {
	f, err := t.feed(feed)
	if err != nil {
		return state.FeedMeta{}, false, err
	}
	return f.meta, f.held, nil
}

func (t *tx) AppendFeed(feed string, data []byte, nowMs uint64) (state.FeedEntry, error) {
	if nowMs > math.MaxInt64 {
		return state.FeedEntry{}, errors.New("keywire: sqlitestore feed time out of range")
	}
	f, err := t.feed(feed)
	if err != nil {
		return state.FeedEntry{}, err
	}
	m, held := f.meta, f.held
	rows, size := t.rows+1, t.bytes+int64(len(data))
	if rows > t.s.limits.Rows || size > t.s.limits.Bytes || m.Head == maxVersion {
		return state.FeedEntry{}, state.ErrFull
	}
	if !held {
		if t.colls+1 > t.s.limits.Collections {
			return state.FeedEntry{}, state.ErrFull
		}
		if _, err := rand.Read(m.Nonce[:]); err != nil {
			return state.FeedEntry{}, err
		}
		m.Start = 1
		if _, err := t.exec("INSERT INTO keywire_state_feeds (name, nonce, start, head, last_ms) VALUES (?, ?, 1, 0, 0)", feed, m.Nonce[:]); err != nil {
			return state.FeedEntry{}, err
		}
		t.colls++
	}
	e := state.FeedEntry{Seq: m.Head + 1, TimeMs: max(nowMs, m.LastMs), Data: data}
	if data == nil {
		data = []byte{}
	}
	if _, err := t.exec("INSERT INTO keywire_state_entries (feed, seq, time_ms, data) VALUES (?, ?, ?, ?)", feed, int64(e.Seq), int64(e.TimeMs), data); err != nil {
		return state.FeedEntry{}, err
	}
	m.Head, m.LastMs = e.Seq, e.TimeMs
	f.meta, f.held, f.dirty = m, true, true
	t.rows, t.bytes = rows, size
	return e, nil
}

func (t *tx) TrimFeed(feed string, before, beforeMs uint64) (int, error) {
	f, err := t.feed(feed)
	if err != nil || !f.held || f.meta.Start > f.meta.Head {
		return 0, err
	}
	m := f.meta
	cut := min(before, m.Head+1)
	if beforeMs > 0 && cut <= m.Head {
		// Times never decrease, so the entries before beforeMs are a
		// prefix: it ends at the first entry at or after it.
		var first int64
		err := t.row("SELECT seq FROM keywire_state_entries WHERE feed = ? AND time_ms >= ? ORDER BY time_ms, seq LIMIT 1", feed, int64(min(beforeMs, math.MaxInt64))).Scan(&first)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			cut = m.Head + 1
		case err != nil:
			return 0, err
		default:
			cut = max(cut, uint64(first))
		}
	}
	if cut <= m.Start {
		return 0, nil
	}
	// Entries are contiguous from Start: cut - Start of them go.
	n := int64(cut - m.Start)
	var size int64
	if err := t.row("SELECT ifnull(sum(length(data)), 0) FROM keywire_state_entries WHERE feed = ? AND seq < ?", feed, int64(cut)).Scan(&size); err != nil {
		return 0, err
	}
	if _, err := t.exec("DELETE FROM keywire_state_entries WHERE feed = ? AND seq < ?", feed, int64(cut)); err != nil {
		return 0, err
	}
	f.meta.Start, f.dirty = cut, true
	t.rows -= n
	t.bytes -= size
	return int(n), nil
}

func (t *tx) DropFeed(feed string) error {
	f, err := t.feed(feed)
	if err != nil || !f.held {
		return err
	}
	var n, size int64
	if err := t.row("SELECT count(*), ifnull(sum(length(data)), 0) FROM keywire_state_entries WHERE feed = ?", feed).Scan(&n, &size); err != nil {
		return err
	}
	if _, err := t.exec("DELETE FROM keywire_state_entries WHERE feed = ?", feed); err != nil {
		return err
	}
	if _, err := t.exec("DELETE FROM keywire_state_feeds WHERE name = ?", feed); err != nil {
		return err
	}
	*f = txFeed{meta: state.FeedMeta{Start: 1}}
	t.rows -= n
	t.bytes -= size
	t.colls--
	return nil
}

func (t *tx) Feeds(after string, limit int) ([]string, error) {
	if limit < 1 {
		return nil, nil
	}
	st, err := t.stmt("SELECT name FROM keywire_state_feeds WHERE name > ? ORDER BY name LIMIT ?")
	if err != nil {
		return nil, err
	}
	rows, err := st.QueryContext(t.ctx, after, int64(limit))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}
