package state

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/statepb"
	"github.com/openvandra/keywire/go/internal/stateshared"
)

// Feed declares a feed (spec/state.md, 2.10): an append-only log this
// Node writes in its own store transactions (Tx.Append) and serves to the
// peers its Access and Authorize admit, each entry only to the readers
// Filter allows. Each Node keeps only its own feeds.
type Feed struct {
	// Name is the feed's exact name, or with Prefix a prefix: feeds are
	// often made per object. The longest matching prefix wins.
	Name   string
	Prefix bool
	// Access is who may read the feed: required; NoPeers for local use
	// only.
	Access Access
	// Filter, if set, decides on this Node whether peer sees e. It is
	// asked for every entry a reader is about to be sent, each reader
	// apart, so it must be quick and must not block; it runs on the
	// reader's goroutine, outside the State's locks, and must not modify
	// e.Data, which other readers share. An entry it refuses
	// is withheld: the reader learns only that its position moved past
	// it. nil shows every entry to every reader admitted.
	Filter func(peer keywire.Peer, feed string, e FeedEntry) bool
	// MaxEntries is how many entries the feed keeps, the oldest dropped
	// first as an append passes it: 0 takes DefaultFeedEntries; at most
	// 2^31-1.
	MaxEntries int
	// MaxAge, if set, drops entries appended longer ago, within
	// Options.FeedSweep: at least 1 s; 0 keeps entries until MaxEntries.
	MaxAge time.Duration
	// Compress: the feed's batches go compressed (5.5). Off by default;
	// never on a feed holding secrets beside data a peer can influence.
	Compress bool
}

// DefaultFeedEntries is the MaxEntries a Feed takes when it sets none.
const DefaultFeedEntries = 10000

// FeedCursor is a reader's position in a feed: every entry up to Seq, in
// the feed's life named by Epoch, was read or withheld.
type FeedCursor struct {
	Epoch [16]byte
	Seq   uint64
}

// FeedBatch is a reader's next entries of a feed.
type FeedBatch struct {
	// Reset: the feed is not the one the reader's cursor names (a new
	// store, a dropped feed, or no cursor yet): what the reader holds of
	// it is gone, and the entries follow from the feed's start.
	Reset bool
	// Missed counts the entries the feed dropped past the reader's
	// position before the reader read them: they were trimmed by
	// retention. The entries follow from the feed's start.
	Missed uint64
	// Synced: Cursor reaches the feed's head as the Node read it.
	Synced bool
	// Entries are those the reader may see, ascending.
	Entries []FeedEntry
	// Cursor is where the reader is after the batch, to resume from.
	Cursor FeedCursor
}

// feedDecl is a declared feed, defaults taken.
type feedDecl struct{ Feed }

// feeds are a State's declared feeds.
type feeds struct {
	exact    map[string]*feedDecl
	prefixes []*feedDecl // longest first
	aged     bool        // some feed has a MaxAge
}

func (s *State) declareFeeds(fs []Feed) error {
	s.feeds.exact = map[string]*feedDecl{}
	if len(fs) == 0 {
		return nil
	}
	if _, ok := s.store.(FeedStore); !ok {
		return fmt.Errorf("keywire: state feeds need a Store that keeps them (a FeedStore); %T is not one", s.store)
	}
	for _, f := range fs {
		d := &feedDecl{Feed: f}
		if err := checkAccess(f.Access, true); err != nil {
			return fmt.Errorf("keywire: state feed %q: %w", f.Name, err)
		}
		if f.Access&Local != 0 {
			return fmt.Errorf("keywire: state feed %q: only commands and queries take Local", f.Name)
		}
		if !f.Prefix && !stateshared.ValidName(f.Name, s.limits.MaxName) || f.Prefix && f.Name != "" && !stateshared.ValidName(f.Name, s.limits.MaxName) {
			return fmt.Errorf("keywire: state feed name %q is not a name", f.Name)
		}
		if err := (intBound{"MaxEntries", &d.MaxEntries, DefaultFeedEntries, 1, 1<<31 - 1}).check(); err != nil {
			return err
		}
		if f.MaxAge < 0 || f.MaxAge > 0 && f.MaxAge < time.Second {
			return fmt.Errorf("keywire: state feed %q: MaxAge is 0 or at least 1s", f.Name)
		}
		s.feeds.aged = s.feeds.aged || f.MaxAge > 0
		if f.Prefix {
			if slices.ContainsFunc(s.feeds.prefixes, func(p *feedDecl) bool { return p.Name == f.Name }) {
				return fmt.Errorf("keywire: state feed prefix %q is declared twice", f.Name)
			}
			s.feeds.prefixes = append(s.feeds.prefixes, d)
			continue
		}
		if s.feeds.exact[f.Name] != nil {
			return fmt.Errorf("keywire: state feed %q is declared twice", f.Name)
		}
		s.feeds.exact[f.Name] = d
	}
	slices.SortFunc(s.feeds.prefixes, func(a, b *feedDecl) int { return len(b.Name) - len(a.Name) })
	return nil
}

// feedDecl is the declaration feed falls under.
func (s *State) feedDecl(feed string) (*feedDecl, error) {
	if !stateshared.ValidName(feed, s.limits.MaxName) {
		return nil, fmt.Errorf("%w: %q is not a feed name", ErrNotFound, feed)
	}
	if d := s.feeds.exact[feed]; d != nil {
		return d, nil
	}
	for _, p := range s.feeds.prefixes {
		if strings.HasPrefix(feed, p.Name) {
			return p, nil
		}
	}
	return nil, fmt.Errorf("%w: no feed %q", ErrNotFound, feed)
}

// feedsGuests reports whether a feed admits guests.
func (s *State) feedsGuests() bool {
	for _, d := range s.feeds.exact {
		if d.Access&Guests != 0 {
			return true
		}
	}
	for _, d := range s.feeds.prefixes {
		if d.Access&Guests != 0 {
			return true
		}
	}
	return false
}

func feedKey(feed string) string { return "f/" + feed }

// feedEpoch names one life of a feed: of the store, whose epoch is new
// when it is restored or replaced, and of the feed in it, whose nonce is
// new when it is created again after a drop.
func feedEpoch(store, nonce [16]byte) [16]byte {
	h := sha256.New()
	h.Write([]byte("keywire state feed epoch\x00"))
	h.Write(store[:])
	h.Write(nonce[:])
	return [16]byte(h.Sum(nil))
}

// feedTx is the transaction's store transaction as a FeedStoreTx.
func (t *stateTx) feedTx() (FeedStoreTx, error) {
	f, ok := t.st.(FeedStoreTx)
	if !ok {
		return nil, errors.New("keywire: the state Store keeps no feeds")
	}
	return f, nil
}

// Append appends data to feed in the transaction: it commits with the
// update's other writes or not at all, and the feed's subscribers learn of
// it once committed. It counts toward TxRows as a row and toward TxBytes
// as its data.
func (t *stateTx) Append(feed string, data []byte) (FeedEntry, error) {
	if t.done {
		return FeedEntry{}, errTxEnded
	}
	d, err := t.s.feedDecl(feed)
	if err != nil {
		return FeedEntry{}, err
	}
	if len(data) > t.s.limits.MaxValue {
		return FeedEntry{}, fmt.Errorf("keywire: a state feed entry is at most %d bytes", t.s.limits.MaxValue)
	}
	if t.writes+1 > t.s.limits.TxRows || t.bytes+len(data) > t.s.limits.TxBytes {
		return FeedEntry{}, fmt.Errorf("%w: a transaction writes at most %d rows and %d bytes", ErrFull, t.s.limits.TxRows, t.s.limits.TxBytes)
	}
	ft, err := t.feedTx()
	if err != nil {
		return FeedEntry{}, err
	}
	e, err := ft.AppendFeed(feed, cloneData(data), unixMs(t.now))
	if err != nil {
		return FeedEntry{}, err
	}
	t.writes++
	t.bytes += len(data)
	t.touchFeed(feed, d)
	if t.appended == nil {
		t.appended = map[string][]FeedEntry{}
	}
	if d := t.appended[feed]; len(d) > 0 && d[len(d)-1].Seq+1 != e.Seq {
		// Dropped and written again within the transaction.
		clear(d)
		t.appended[feed] = d[:0]
	}
	t.appended[feed] = append(t.appended[feed], e)
	return e, nil
}

// DropFeed removes feed whole: its entries and its place among the
// store's collections. A reader of it resets; written again, it starts
// over under a new epoch. It counts toward TxRows as a row and toward
// TxBytes as the feed's name.
func (t *stateTx) DropFeed(feed string) error {
	if t.done {
		return errTxEnded
	}
	d, err := t.s.feedDecl(feed)
	if err != nil {
		return err
	}
	if t.writes+1 > t.s.limits.TxRows || t.bytes+len(feed) > t.s.limits.TxBytes {
		return fmt.Errorf("%w: a transaction writes at most %d rows and %d bytes", ErrFull, t.s.limits.TxRows, t.s.limits.TxBytes)
	}
	ft, err := t.feedTx()
	if err != nil {
		return err
	}
	if err := ft.DropFeed(feed); err != nil {
		return err
	}
	t.writes++
	t.bytes += len(feed)
	t.touchFeed(feed, d)
	return nil
}

// FeedHead is feed's cursor at its head as of the transaction's own
// writes. It reads, so it counts toward neither TxRows nor TxBytes.
func (t *stateTx) FeedHead(feed string) (FeedCursor, error) {
	if t.done {
		return FeedCursor{}, errTxEnded
	}
	if _, err := t.s.feedDecl(feed); err != nil {
		return FeedCursor{}, err
	}
	ft, err := t.feedTx()
	if err != nil {
		return FeedCursor{}, err
	}
	m, held, err := ft.FeedMeta(feed)
	if err != nil {
		return FeedCursor{}, err
	}
	if !held {
		// As a read names a feed the store does not hold (2.10).
		m = FeedMeta{}
	}
	return FeedCursor{Epoch: feedEpoch(t.s.epoch, m.Nonce), Seq: m.Head}, nil
}

func (t *stateTx) touchFeed(feed string, d *feedDecl) {
	if t.feeds == nil {
		t.feeds = map[string]*feedDecl{}
	}
	t.feeds[feed] = d
}

func unixMs(t time.Time) uint64 { return uint64(max(1, t.UnixMilli())) }

// trimFeeds applies retention to the feeds the transaction appended to,
// within it: an entry past MaxEntries, or older than MaxAge, never
// commits.
func (t *stateTx) trimFeeds() error {
	if len(t.feeds) == 0 {
		return nil
	}
	ft, err := t.feedTx()
	if err != nil {
		return err
	}
	t.after = make(map[string]feedAfter, len(t.feeds))
	for name, d := range t.feeds {
		if err := trimFeed(ft, name, d, t.now); err != nil {
			return err
		}
		m, held, err := ft.FeedMeta(name)
		if err != nil {
			return err
		}
		t.after[name] = feedAfter{m, held}
	}
	return nil
}

// feedAfter is a feed's meta as a transaction leaves it.
type feedAfter struct {
	meta FeedMeta
	held bool
}

// trimFeed drops what feed keeps past its retention.
func trimFeed(ft FeedStoreTx, name string, d *feedDecl, now time.Time) error {
	m, held, err := ft.FeedMeta(name)
	if err != nil || !held {
		return err
	}
	before := uint64(0)
	if keep := uint64(d.MaxEntries); m.Head > keep {
		before = m.Head - keep + 1
	}
	beforeMs := uint64(0)
	if d.MaxAge > 0 {
		beforeMs = unixMs(now.Add(-d.MaxAge))
	}
	_, err = ft.TrimFeed(name, before, beforeMs)
	return err
}

// sweepFeeds drops, every FeedSweep, the entries of every feed held that
// passed their MaxAge, a page of feeds per transaction.
func (s *State) sweepFeeds() {
	defer s.wg.Done()
	t := time.NewTicker(s.opts.FeedSweep)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
		}
		// A sweep that fails is tried again at the next tick; one whose
		// commit is indeterminate stops the State, as any update's does.
		_ = s.sweepOnce(s.ctx)
	}
}

// sweepPage is how many feeds one sweep transaction looks at.
const sweepPage = 64

// sweepOnce trims every feed held by age.
func (s *State) sweepOnce(ctx context.Context) error {
	after := ""
	for {
		var names []string
		err := s.updatePurpose(ctx, "sweep", func(t *stateTx) error {
			ft, err := t.feedTx()
			if err != nil {
				return err
			}
			if names, err = ft.Feeds(after, sweepPage); err != nil {
				return err
			}
			for _, name := range names {
				d, err := s.feedDecl(name)
				if err != nil || d.MaxAge == 0 {
					continue
				}
				n, err := ft.TrimFeed(name, 0, unixMs(t.now.Add(-d.MaxAge)))
				if err != nil {
					return err
				}
				if n > 0 {
					t.touchFeed(name, d)
				}
			}
			return nil
		})
		if err != nil || len(names) < sweepPage {
			return err
		}
		after = names[len(names)-1]
	}
}

var errBadFeedPage = errors.New("keywire: a feed page breaking the FeedStore contract")

// readFeed reads the batch after pos (none if !have) for a reader, at
// most limit entries looked at, keep deciding each; nil keeps every one.
func (s *State) readFeed(ctx context.Context, feed string, pos FeedCursor, have bool, limit int, keep func(FeedEntry) bool) (FeedBatch, error) {
	fs := s.store.(FeedStore)
	read := func(after uint64) (FeedPage, [16]byte, error) {
		page, ok := s.tails.page(feed, after, limit, s.limits.PageBytes)
		if !ok {
			var err error
			if page, err = fs.ReadFeed(ctx, feed, after, limit, s.limits.PageBytes); err != nil {
				return page, [16]byte{}, err
			}
		}
		if err := s.checkFeedPage(page, after, limit); err != nil {
			return page, [16]byte{}, err
		}
		return page, feedEpoch(s.epoch, page.Nonce), nil
	}
	after := uint64(0)
	if have {
		after = pos.Seq
	}
	page, epoch, err := read(after)
	if err != nil {
		return FeedBatch{}, err
	}
	var b FeedBatch
	switch {
	case !have || epoch != pos.Epoch || pos.Seq > page.Head:
		b.Reset = true
		if after > 0 {
			after = 0
			if page, epoch, err = read(0); err != nil {
				return FeedBatch{}, err
			}
		}
	case after+1 < page.Start:
		b.Missed = page.Start - after - 1
	}
	next := max(after, page.Start-1)
	if n := len(page.Entries); n > 0 {
		next = page.Entries[n-1].Seq
	}
	b.Cursor, b.Synced = FeedCursor{Epoch: epoch, Seq: next}, next >= page.Head
	for _, e := range page.Entries {
		if keep == nil || keep(e) {
			b.Entries = append(b.Entries, e)
		}
	}
	return b, nil
}

// checkFeedPage checks a page against the FeedStore contract.
func (s *State) checkFeedPage(p FeedPage, after uint64, limit int) error {
	if p.Start < 1 || p.Start > p.Head+1 || p.Head > maxVersion || len(p.Entries) > limit {
		return errBadFeedPage
	}
	from, size := max(after+1, p.Start), 0
	for i, e := range p.Entries {
		size += len(e.Data)
		if e.Seq != from+uint64(i) || e.Seq > p.Head || len(e.Data) > s.limits.MaxValue || i > 0 && size > s.limits.PageBytes {
			return errBadFeedPage
		}
	}
	return nil
}

// ReadFeed reads feed on this Node, unfiltered, from from (nil: from its
// start): at most limit entries, 1 to PageEntries, and PageBytes of
// data, but at least one if any.
func (s *State) ReadFeed(ctx context.Context, feed string, from *FeedCursor, limit int) (FeedBatch, error) {
	if err := s.stopped(); err != nil {
		return FeedBatch{}, err
	}
	if _, err := s.feedDecl(feed); err != nil {
		return FeedBatch{}, err
	}
	if limit < 1 || limit > s.limits.PageEntries {
		return FeedBatch{}, fmt.Errorf("keywire: a feed read takes 1 to %d entries", s.limits.PageEntries)
	}
	var pos FeedCursor
	if from != nil {
		pos = *from
	}
	return s.readFeed(ctx, feed, pos, from != nil, limit, nil)
}

// peerFeed is the declaration of feed for a peer in role, if it may read
// it by Access.
func (s *State) peerFeed(role Access, feed string) (*feedDecl, error) {
	if !stateshared.ValidName(feed, s.limits.MaxName) {
		return nil, badRequest("not a feed name")
	}
	d, err := s.feedDecl(feed)
	if err != nil {
		if role == Guests {
			return nil, errForbidden
		}
		return nil, notFound("no feed " + feed)
	}
	if d.Access&role == 0 {
		return nil, errForbidden
	}
	return d, nil
}

// keep is d's filter for peer, nil if it has none.
func (d *feedDecl) keep(peer keywire.Peer, feed string) func(FeedEntry) bool {
	if d.Filter == nil {
		return nil
	}
	return func(e FeedEntry) bool { return d.Filter(peer, feed, e) }
}

func feedRequestCursor(epoch []byte, after uint64) (FeedCursor, bool, error) {
	switch len(epoch) {
	case 0:
		if after != 0 {
			return FeedCursor{}, false, errInvalid
		}
		return FeedCursor{}, false, nil
	case 16:
		return FeedCursor{Epoch: [16]byte(epoch), Seq: after}, true, nil
	}
	return FeedCursor{}, false, errInvalid
}

func feedBatchEnv(b FeedBatch) *statepb.Envelope {
	m := &statepb.FeedBatch{Reset_: b.Reset, Epoch: b.Cursor.Epoch[:], Next: b.Cursor.Seq, Missed: b.Missed, Synced: b.Synced}
	m.Entries = make([]*statepb.FeedEntry, len(b.Entries))
	for i, e := range b.Entries {
		m.Entries[i] = &statepb.FeedEntry{Seq: e.Seq, TimeMs: e.TimeMs, Data: e.Data}
	}
	return &statepb.Envelope{Body: &statepb.Envelope_Feed{Feed: m}}
}

// serveFeed sends a feed's entries after the reader's cursor, each only
// if the feed's filter allows the reader, then follows the feed as
// appends commit. It keeps no queue: woken, it reads the next page from
// the store, so a reader that lags holds nothing here but the batch in
// hand, and one that takes no batch for FeedStall is cut off (code 3) to
// resume later from its cursor. Appends never wait for a reader.
func (s *State) serveFeed(ctx context.Context, c *keywire.Conn, x *conv, peer keywire.Peer, role Access, req *statepb.SubscribeFeed) error {
	name := req.GetFeed()
	d, err := s.peerFeed(role, name)
	if err != nil {
		return err
	}
	pos, have, err := feedRequestCursor(req.GetEpoch(), req.GetAfter())
	if err != nil {
		return err
	}
	x.st.SetWriteCompression(d.Compress)
	g, ctx := s.guard(ctx, c, x.st, peer, KindSubscribeFeed, name, func() Access { return d.Access })
	defer g.end()
	ctx, _ = until(ctx, x)
	defer s.tails.follow(name)()
	key := feedKey(name)
	first, synced, subscribed := true, false, false
	release := noRelease
	defer func() { release() }()
	for {
		at, err := g.wait(ctx)
		if err != nil {
			return refusedOrNil(err)
		}
		release()
		var ch <-chan struct{}
		ch, release = s.wakeKey(key)
		if err := s.stopped(); err != nil {
			return failInternal(err)
		}
		// Read for the peer as the check just passed found it.
		b, err := s.readFeed(ctx, name, pos, have, s.limits.PageEntries, d.keep(g.current(), name))
		if err != nil {
			if ctx.Err() != nil {
				return refusedOrNil(g.why(ctx))
			}
			return failInternal(err)
		}
		if !subscribed && s.opts.OnSubscribed != nil {
			s.opts.OnSubscribed(peer, name)
		}
		subscribed = true
		// A batch goes when it has entries, or news: the first, a reset,
		// a loss, or reaching the head. Entries the filter withheld while
		// following the head send nothing, so a reader does not learn
		// when they come.
		if first || b.Reset || b.Missed > 0 || len(b.Entries) > 0 || b.Synced && !synced {
			taken, err := g.write(at, func() error { return s.sendStalled(x, feedBatchEnv(b)) })
			if !taken {
				// Dropped by a raise: read again from pos once checked.
				continue
			}
			if err != nil {
				if errors.Is(err, os.ErrDeadlineExceeded) {
					x.st.Reset(codeSlow)
				}
				return nil
			}
			synced = b.Synced
		}
		first, pos, have = false, b.Cursor, true
		if !b.Synced {
			continue
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return refusedOrNil(g.why(ctx))
		}
	}
}

// sendStalled sends env, or gives up once FeedStall passes with the
// stream full.
func (s *State) sendStalled(x *conv, env *statepb.Envelope) error {
	_ = x.st.SetWriteDeadline(time.Now().Add(s.opts.FeedStall))
	defer func() { _ = x.st.SetWriteDeadline(time.Time{}) }()
	return x.send(env)
}

// serveReadFeed answers one batch of the feed after the reader's cursor,
// filtered for it, then ends the stream.
func (s *State) serveReadFeed(ctx context.Context, c *keywire.Conn, x *conv, peer keywire.Peer, role Access, req *statepb.ReadFeed) error {
	name := req.GetFeed()
	if req.GetLimit() == 0 || req.GetLimit() > uint64(s.limits.PageEntries) {
		return errInvalid
	}
	pos, have, err := feedRequestCursor(req.GetEpoch(), req.GetAfter())
	if err != nil {
		return err
	}
	d, err := s.peerFeed(role, name)
	if err != nil {
		return err
	}
	x.st.SetWriteCompression(d.Compress)
	ctx, err = s.guardRequest(ctx, c, x, peer, KindReadFeed, name, d.Access)
	if err != nil {
		return err
	}
	b, err := s.readFeed(ctx, name, pos, have, int(req.GetLimit()), d.keep(x.g.current(), name))
	if err != nil {
		return failInternal(err)
	}
	return x.send(feedBatchEnv(b))
}
