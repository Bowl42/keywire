package state

import "context"

// FeedEntry is one entry of a feed (spec/state.md, 2.10).
type FeedEntry struct {
	// Seq is the entry's sequence number in its feed: 1 to 2^63-1, one
	// more than the entry appended before it.
	Seq uint64
	// TimeMs is the Unix time in milliseconds the entry was appended at,
	// never below the entry before it.
	TimeMs uint64
	// Data is the application's payload, at most MaxValue bytes.
	Data []byte
}

// FeedMeta is what a store keeps of a feed beside its entries.
type FeedMeta struct {
	// Nonce is drawn when the feed is created, and again when it is
	// created after a DropFeed: it names one life of the feed.
	Nonce [16]byte
	// Start is the lowest sequence number held, Head the highest
	// appended: Start is Head+1 when the feed holds no entry.
	Start, Head uint64
	// LastMs is the TimeMs of the last entry appended.
	LastMs uint64
}

// FeedPage is entries of one feed, with its meta, from one committed
// snapshot. A feed the store does not hold reads as a zero FeedMeta with
// Start 1.
type FeedPage struct {
	FeedMeta
	Entries []FeedEntry
}

// FeedStore is a Store that also keeps feeds: append-only entries an
// Update appends, trimmed from the start (spec/state.md, 4.1). A State
// declaring feeds needs one; MemStore and the SQLite store are.
type FeedStore interface {
	Store
	// ReadFeed returns the entries of feed with Seq > after, ascending,
	// from one committed snapshot, with its meta: at most limit, and
	// stopping before their data exceeds maxBytes, but at least one if
	// any. It never waits for an Update in progress.
	ReadFeed(ctx context.Context, feed string, after uint64, limit, maxBytes int) (FeedPage, error)
}

// FeedStoreTx is a StoreTx of a FeedStore. Its feeds count toward the
// store's limits: a feed held as a collection, each entry as a row of
// its data's bytes.
type FeedStoreTx interface {
	StoreTx
	// AppendFeed appends data to feed at Seq Head+1 and TimeMs the
	// greater of nowMs and the feed's LastMs, creating the feed, with a
	// new Nonce and Start 1, if it is not held. ErrFull past a limit or
	// at Seq 2^63-1.
	AppendFeed(feed string, data []byte, nowMs uint64) (FeedEntry, error)
	// TrimFeed drops the entries of feed with Seq < before, and those
	// with TimeMs < beforeMs (a prefix, as times never decrease); Start
	// rises past them. It returns how many it dropped; a feed not held is
	// left as it is.
	TrimFeed(feed string, before, beforeMs uint64) (int, error)
	// DropFeed removes feed whole, its entries and meta, so it no longer
	// counts toward the limits; a feed not held is left as it is.
	DropFeed(feed string) error
	// FeedMeta returns feed's meta as of the transaction's own writes.
	FeedMeta(feed string) (FeedMeta, bool, error)
	// Feeds returns at most limit names of feeds held, ascending, each
	// after after.
	Feeds(after string, limit int) ([]string, error)
}
