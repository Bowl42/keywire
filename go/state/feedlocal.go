package state

import (
	"context"
	"sync"
)

// localFeed follows a feed of this Node's own store for a FeedSubscription
// State.SubscribeFeed made. It is read in Next, on the caller's goroutine,
// and starts none: woken, it reads its next page, as a peer's subscription
// is served (spec/state.md, 2.10), so it holds nothing but the batch in
// hand.
type localFeed struct {
	s        *State
	name     string
	ctx      context.Context // the subscription's: its end ends it
	synced   bool            // the last batch returned was synced
	err      error           // what ended it, returned by every Next after
	once     sync.Once
	closed   chan struct{}
	unfollow func()
	// mu guards unwatch: ctx may end, and end run, before SubscribeFeed
	// has set it.
	mu      sync.Mutex
	unwatch func() bool
}

// SubscribeFeed follows feed in this Node's own store from from, as a
// peer's Client.SubscribeFeed does on the Node, unfiltered: nil starts at
// the feed's start, with a reset; a cursor, from a batch, Tx.FeedHead or a
// FeedSubscription, resumes after it. Its batches are those a peer the
// filter refuses nothing would be sent, the first even if empty, and a
// cursor below the feed's start is told Missed. It ends when ctx ends,
// when Close is called, or on any error Next returns; nothing is cut off
// for lagging, as no batch waits on it. A Node keeps no other
// state per subscription than its feed's tail (2.10).
func (s *State) SubscribeFeed(ctx context.Context, feed string, from *FeedCursor) (*FeedSubscription, error) {
	if err := s.stopped(); err != nil {
		return nil, err
	}
	if _, err := s.feedDecl(feed); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	l := &localFeed{s: s, name: feed, ctx: ctx, closed: make(chan struct{})}
	l.unfollow = s.tails.follow(feed)
	l.mu.Lock()
	l.unwatch = context.AfterFunc(ctx, func() { l.end(nil) })
	l.mu.Unlock()
	fs := &FeedSubscription{local: l, first: true}
	if from != nil {
		fs.cursor, fs.have = *from, true
	}
	return fs, nil
}

// end ends the subscription with err (ctx's error if nil) and lets go of
// what it holds; the first end decides.
func (l *localFeed) end(err error) {
	l.once.Do(func() {
		if err == nil {
			err = l.ctx.Err()
		}
		l.err = err
		close(l.closed)
		l.mu.Lock()
		l.unwatch()
		l.mu.Unlock()
		l.unfollow()
	})
}

// next is the next batch after pos (none if !have): it reads until it has
// entries or news, the first batch, a reset, a loss, or reaching the head
// after a batch that did not, waiting for an update that changes the feed
// once at the head.
func (l *localFeed) next(ctx context.Context, first bool, pos FeedCursor, have bool) (FeedBatch, error) {
	s := l.s
	for {
		ch, release := s.wakeKey(feedKey(l.name))
		b, err := l.read(ctx, pos, have)
		if err != nil {
			release()
			l.end(err)
			return FeedBatch{}, err
		}
		if first || b.Reset || b.Missed > 0 || len(b.Entries) > 0 || b.Synced && !l.synced {
			release()
			l.synced = b.Synced
			return b, nil
		}
		pos, have = b.Cursor, true
		if !b.Synced {
			release()
			continue
		}
		select {
		case <-ch:
			release()
		case <-l.closed:
			release()
			return FeedBatch{}, l.err
		case <-ctx.Done():
			release()
			l.end(ctx.Err())
			return FeedBatch{}, ctx.Err()
		}
	}
}

func (l *localFeed) read(ctx context.Context, pos FeedCursor, have bool) (FeedBatch, error) {
	s := l.s
	if l.ctx.Err() != nil {
		// Ended before its AfterFunc ran.
		l.end(nil)
	}
	select {
	case <-l.closed:
		return FeedBatch{}, l.err
	default:
	}
	if err := s.stopped(); err != nil {
		return FeedBatch{}, err
	}
	if err := ctx.Err(); err != nil {
		return FeedBatch{}, err
	}
	return s.readFeed(ctx, l.name, pos, have, s.limits.PageEntries, nil)
}
