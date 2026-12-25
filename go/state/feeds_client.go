package state

import (
	"context"
	"errors"
	"fmt"
	"io"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/statepb"
)

// ErrFeedStalled is a feed subscription the Node cut off because it took
// no batch for the Node's FeedStall: subscribe again from its Cursor.
var ErrFeedStalled = errors.New("keywire: the Node cut off a feed subscription that took no batch in time")

// maxFeedTime bounds a feed entry's TimeMs on the wire: 2^53-1.
const maxFeedTime = 1<<53 - 1

// FeedSubscription follows one feed: on another Node (Client.SubscribeFeed)
// or in this Node's own store (State.SubscribeFeed), with the same
// batches. It is used from one goroutine.
type FeedSubscription struct {
	x      *conv
	cl     *Client
	local  *localFeed
	first  bool
	cursor FeedCursor
	have   bool
}

// SubscribeFeed follows feed on the Node from from: nil starts at the
// feed's start, with a reset; a cursor resumes after it, as a batch's
// Cursor or FeedSubscription.Cursor gives it, across connections and
// paths. A Node of a release without feeds resets the stream as
// malformed, which Next returns.
func (cl *Client) SubscribeFeed(ctx context.Context, feed string, from *FeedCursor) (result *FeedSubscription, err error) {
	completed := false
	if cl.observer != nil {
		var report *requestObservation
		ctx, report = cl.startRequest(ctx, "subscribe_feed", feed, nil)
		defer func() {
			if !completed {
				report.finish(errObservationPanic)
			} else if err != nil {
				report.finish(err)
			}
		}()
	}
	req := &statepb.SubscribeFeed{Feed: feed}
	fs := &FeedSubscription{cl: cl, first: true}
	if from != nil {
		req.Epoch, req.After = from.Epoch[:], from.Seq
		fs.cursor, fs.have = *from, true
	}
	x, err := cl.open(ctx, &statepb.Envelope{Body: &statepb.Envelope_SubscribeFeed{SubscribeFeed: req}})
	completed = true
	if err != nil {
		return nil, err
	}
	fs.x = x
	return fs, nil
}

// Cursor is where the subscription is: the cursor it was opened with
// until its first batch, then the last batch's.
func (fs *FeedSubscription) Cursor() (FeedCursor, bool) { return fs.cursor, fs.have }

// Next returns the next batch. An error ends the subscription; the
// reader subscribes again from Cursor.
func (fs *FeedSubscription) Next(ctx context.Context) (result FeedBatch, resultErr error) {
	if fs.local != nil {
		b, err := fs.local.next(ctx, fs.first, fs.cursor, fs.have)
		if err != nil {
			return FeedBatch{}, err
		}
		fs.first, fs.cursor, fs.have = false, b.Cursor, true
		return b, nil
	}
	if fs.x.observation != nil {
		defer func() {
			var bytes int64
			for _, e := range result.Entries {
				bytes += int64(len(e.Data))
			}
			fs.x.observation.batch(resultErr, 0, int64(len(result.Entries)), bytes)
		}()
	}
	defer context.AfterFunc(ctx, func() { fs.x.st.Reset(keywire.CodeCancel) })()
	var env *statepb.Envelope
	var err error
	if fs.first {
		env, err = fs.cl.first(fs.x)
	} else {
		env, err = fs.x.recv(false)
		if f := env.GetFailure(); err == nil && f != nil {
			if err = checkAnswer(f.GetCode(), f.GetMessage()); err == nil {
				err = &Failure{Code: f.GetCode(), Message: f.GetMessage()}
			}
		}
	}
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		} else if r := (*keywire.ResetError)(nil); errors.As(err, &r) && r.Remote && r.Code == codeSlow {
			err = fmt.Errorf("%w: %w", ErrFeedStalled, err)
		}
		return FeedBatch{}, err
	}
	b, err := fs.cl.feedBatch(env, fs.cursor, fs.have, fs.first)
	if err != nil {
		fs.x.st.Reset(codeInvalid)
		return FeedBatch{}, err
	}
	fs.first, fs.cursor, fs.have = false, b.Cursor, true
	return b, nil
}

// Close ends the subscription; a local one's Next returns ErrClosed.
func (fs *FeedSubscription) Close() error {
	if fs.local != nil {
		fs.local.end(ErrClosed)
		return nil
	}
	err := fs.x.st.Close()
	if fs.x.observation != nil {
		fs.x.observation.finish(err)
	}
	return err
}

var errFeedOrder = fmt.Errorf("%w: a feed batch out of order", ErrInvalidExchange)

// feedBatch checks a feed batch against the cursor it follows (none if
// !have): a reset when there is none, or as the first answer to any; an
// epoch that changes only with a reset; entries ascending, past the
// cursor and what was missed, up to the batch's own cursor.
func (cl *Client) feedBatch(env *statepb.Envelope, cur FeedCursor, have, first bool) (FeedBatch, error) {
	m := env.GetFeed()
	if m == nil || len(m.GetEpoch()) != 16 {
		return FeedBatch{}, errUnexpected
	}
	b := FeedBatch{Reset: m.GetReset_(), Missed: m.GetMissed(), Synced: m.GetSynced(), Cursor: FeedCursor{Epoch: [16]byte(m.GetEpoch()), Seq: m.GetNext()}}
	from := uint64(0)
	switch {
	case b.Reset:
		if b.Missed != 0 {
			return FeedBatch{}, errFeedOrder
		}
	case !have || b.Cursor.Epoch != cur.Epoch:
		return FeedBatch{}, errFeedOrder
	default:
		from = cur.Seq + b.Missed
		if from < cur.Seq || b.Cursor.Seq < from {
			return FeedBatch{}, errFeedOrder
		}
	}
	if !first && !b.Reset && len(m.GetEntries()) == 0 && b.Missed == 0 && !b.Synced {
		// A batch carries entries or news.
		return FeedBatch{}, errFeedOrder
	}
	if b.Cursor.Seq > maxVersion {
		return FeedBatch{}, errFeedOrder
	}
	b.Entries = make([]FeedEntry, 0, len(m.GetEntries()))
	last := from
	for _, e := range m.GetEntries() {
		if e.GetSeq() <= last || e.GetSeq() > b.Cursor.Seq || e.GetTimeMs() == 0 || e.GetTimeMs() > maxFeedTime || len(e.GetData()) > cl.limits.MaxValue {
			return FeedBatch{}, errFeedOrder
		}
		data := e.GetData()
		if data == nil {
			data = []byte{}
		}
		b.Entries = append(b.Entries, FeedEntry{Seq: e.GetSeq(), TimeMs: e.GetTimeMs(), Data: data})
		last = e.GetSeq()
	}
	return b, nil
}

// ReadFeed reads once the entries of feed after from (nil: from its
// start) that the Node lets this device see, looking at at most limit
// entries, 1 to PageEntries: the batch may hold fewer, even none, with
// its Cursor past those withheld. Read on from its Cursor until Synced.
func (cl *Client) ReadFeed(ctx context.Context, feed string, from *FeedCursor, limit int) (result FeedBatch, err error) {
	completed := false
	if cl.observer != nil {
		var report *requestObservation
		ctx, report = cl.startRequest(ctx, "read_feed", feed, nil)
		defer func() {
			if !completed {
				report.finish(errObservationPanic)
			} else {
				report.finish(err)
			}
		}()
	}
	defer func() { completed = true }()
	if limit < 1 || limit > cl.limits.PageEntries {
		return FeedBatch{}, fmt.Errorf("keywire: a feed read takes 1 to %d entries", cl.limits.PageEntries)
	}
	req := &statepb.ReadFeed{Feed: feed, Limit: uint64(limit)}
	var cur FeedCursor
	if from != nil {
		req.Epoch, req.After, cur = from.Epoch[:], from.Seq, *from
	}
	x, err := cl.open(ctx, &statepb.Envelope{Body: &statepb.Envelope_ReadFeed{ReadFeed: req}})
	if err != nil {
		return FeedBatch{}, err
	}
	defer x.st.Reset(keywire.CodeCancel)
	defer context.AfterFunc(ctx, func() { x.st.Reset(keywire.CodeCancel) })()
	env, err := cl.first(x)
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return FeedBatch{}, err
	}
	b, err := cl.feedBatch(env, cur, from != nil, true)
	if err != nil {
		return FeedBatch{}, err
	}
	if uint64(len(b.Entries)) > uint64(limit) {
		return FeedBatch{}, errFeedOrder
	}
	// The Node ends the stream after its one batch.
	if _, err := x.recv(false); !errors.Is(err, io.EOF) {
		if ctx.Err() != nil {
			return FeedBatch{}, ctx.Err()
		}
		return FeedBatch{}, fmt.Errorf("%w: more than one batch for a feed read", ErrInvalidExchange)
	}
	return b, nil
}
