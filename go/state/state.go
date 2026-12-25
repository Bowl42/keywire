// Package state replicates application data between a Network's devices:
// rows grouped in collections, append-only logs, commands, queries, blobs
// and channels. Each collection is owned (one Node is the authority and
// clients change it through commands) or shared (every participant holds
// a full replica; the latest write wins). It runs as a keywire Extension
// on one service, 16 unless the application names another, and costs an
// application nothing unless it imports this package. spec/state.md
// specifies it.
package state

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/stateshared"
	"github.com/openvandra/keywire/go/internal/statewire"
	"github.com/openvandra/keywire/go/observe"
)

// DefaultService is the extension service a State runs on unless
// Options.Service names another.
const DefaultService = 16

// Mode is how a collection is kept.
type Mode uint8

const (
	// Owned: one Node is the authority; clients change it through
	// commands.
	Owned Mode = 1
	// Shared: every participant holds a full replica and writes locally;
	// the latest write wins.
	Shared Mode = 2
)

// Storage is where an owned collection's rows live.
type Storage uint8

const (
	// Persistent rows live in the State's Store.
	Persistent Storage = 0
	// Live rows live in memory only, new at every Open.
	Live Storage = 1
)

// Participants is who replicates a shared collection.
type Participants uint8

const (
	// Owners: only devices the roster admits as owners.
	Owners Participants = 0
	// Admitted: every admitted device.
	Admitted Participants = 1
)

// Access is who may make an owned request, by role. It has no default:
// zero is refused wherever an Access is taken.
type Access uint8

const (
	Members Access = 1 << 0
	Nodes   Access = 1 << 1
	Guests  Access = 1 << 2
	// Local admits callers in the State's own process, through Call
	// alone: no connection ever has it. Only commands and queries take it.
	Local Access = 1 << 3
	// NoPeers, alone, declares an owned collection for local use only: no
	// peer may subscribe to it. A registration cannot take it.
	NoPeers Access = 1 << 7
)

// checkAccess refuses an Access that is zero, has an unknown bit,
// combines NoPeers with another, or is NoPeers where local is false.
func checkAccess(a Access, local bool) error {
	switch {
	case a == 0:
		return errors.New("keywire: a state Access is required: Members, Nodes, Guests, Local, or NoPeers for a local collection")
	case a&^(Members|Nodes|Guests|Local|NoPeers) != 0:
		return errors.New("keywire: a state Access has an unknown bit")
	case a&NoPeers != 0 && a != NoPeers:
		return errors.New("keywire: state Access NoPeers stands alone")
	case a == NoPeers && !local:
		return errors.New("keywire: a registration nobody may call is not made: NoPeers is for collections")
	}
	return nil
}

// RowView serves a peer the rows of an owned collection it may see, with
// store cursor semantics: it is asked for every page of every peer's
// subscription, of any role, so it may show each peer its own view.
type RowView interface {
	// ViewRows returns the page of collection after after for peer, as
	// Store.ReadRows does; a *Rejection refuses peer.
	ViewRows(ctx context.Context, peer keywire.Peer, collection string, after uint64, limit, maxBytes int) (Page, error)
}

// Collection declares a collection, or with Prefix, every owned collection
// whose name starts with Name (the longest matching prefix wins).
type Collection struct {
	Name    string
	Prefix  bool
	Mode    Mode
	Storage Storage // owned only
	// Access is who may subscribe (owned only, required; NoPeers for local
	// use only). A shared collection's must be zero: Participants decides
	// its reach.
	Access Access
	// View, if set, serves every peer's subscription instead of the
	// Store (owned only): woken by writes to any collection, and by
	// State.ViewsChanged. Local reads take the Store's rows.
	View RowView
	// Tombstones is how many tombstones are kept (owned only); 0 takes
	// 10000.
	Tombstones   int
	Participants Participants // shared only
	Shared       SharedLimits // shared only
	// Allow decides whether writer may write id (shared only); asked of
	// this device's own writes and of a member's entries, outside the
	// State's lock. Nil allows every participant.
	Allow func(writer keywire.Key, id string) bool
	// Compress has this device compress the rows of the collection it
	// sends: an owned collection's subscription batches, a shared one's
	// sync batches (spec/state.md, 5.5). Off by default. Never set it on a
	// collection holding secrets (credentials, tokens, keys) that also
	// holds, or shares a stream with, rows a peer can influence: the
	// lengths of compressed records then tell that peer about the secret.
	Compress bool
}

// Options configure a State. A zero field takes its default; a value out
// of bounds fails Open.
type Options struct {
	// Observer reports State operations; nil disables observation.
	Observer    observe.Observer
	Service     uint8 // DefaultService if 0
	Limits      Limits
	Collections []Collection
	// Feeds declares the feeds this Node keeps (spec/state.md, 2.10);
	// they need a Store that is a FeedStore.
	Feeds []Feed
	// Store keeps the persistent rows and outcomes; required.
	Store Store
	// Now is the wall clock, time.Now if nil.
	Now func() time.Time
	// Shared sync: Debounce (500 ms) after a change every connection
	// syncs; two owners sync every Interval (10 min); one exchange takes at
	// most SyncTimeout (10 s).
	Debounce, Interval, SyncTimeout time.Duration
	// QueryTimeout bounds one query (10 s). BlobTimeout bounds one attempt
	// of a blob read or write, whole (1 h); BlobIdle the time between its
	// chunks (30 s), at most BlobTimeout (spec/state.md, section 2.9).
	QueryTimeout, BlobTimeout, BlobIdle time.Duration
	// RequestTimeout bounds the wait for a stream's first message (10 s).
	RequestTimeout time.Duration
	// FeedSweep is how often feeds are trimmed by MaxAge (1 min, 1 s to
	// 1 h); FeedStall how long a feed subscriber may leave a batch
	// untaken before it is cut off, to resume from its cursor (30 s, 1 s
	// to 10 min).
	FeedSweep, FeedStall time.Duration
	// Authorize, if set, is asked of every request Access admits, for every
	// role, and again for every open subscription, log subscription and
	// channel when the roster changes or Reauthorize is called; nil
	// allows. Any error, AuthorizeTimeout (5 s) passing, or a full
	// AuthorizeQueue refuses, with forbidden (spec/state.md, section 6).
	// It never runs on a connection's read loop nor under the State's
	// locks, so it may read the State.
	Authorize        func(ctx context.Context, r AuthRequest) error
	AuthorizeTimeout time.Duration
	// OnRefused observes every refused request, of any role, after the
	// fact, with the error that refused it, which the peer never learns;
	// OnSubscribed observes each peer's subscription to rows or a log, of
	// any role, as its first page is read. They must not block.
	OnRefused    func(peer keywire.Peer, request, code string, reason error)
	OnSubscribed func(peer keywire.Peer, name string)
}

func (o *Options) withDefaults() error {
	if o.Service == 0 {
		o.Service = DefaultService
	}
	if o.Service < keywire.FirstExtensionService {
		return fmt.Errorf("keywire: state Options.Service must be %d to 255", keywire.FirstExtensionService)
	}
	if o.Store == nil {
		return errors.New("keywire: state Options.Store is required")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	for _, d := range []struct {
		name   string
		v      *time.Duration
		d      time.Duration
		lo, hi time.Duration
	}{
		{"Debounce", &o.Debounce, 500 * time.Millisecond, time.Millisecond, time.Hour},
		{"Interval", &o.Interval, 10 * time.Minute, time.Second, 7 * day},
		{"SyncTimeout", &o.SyncTimeout, 10 * time.Second, time.Second, 10 * time.Minute},
		{"QueryTimeout", &o.QueryTimeout, 10 * time.Second, time.Millisecond, 10 * time.Minute},
		{"BlobTimeout", &o.BlobTimeout, time.Hour, time.Minute, 24 * time.Hour},
		{"BlobIdle", &o.BlobIdle, 30 * time.Second, time.Second, 10 * time.Minute},
		{"RequestTimeout", &o.RequestTimeout, 10 * time.Second, time.Second, 5 * time.Minute},
		{"AuthorizeTimeout", &o.AuthorizeTimeout, 5 * time.Second, time.Millisecond, time.Minute},
		{"FeedSweep", &o.FeedSweep, time.Minute, time.Second, time.Hour},
		{"FeedStall", &o.FeedStall, 30 * time.Second, time.Second, 10 * time.Minute},
	} {
		if err := duration(d.name, d.v, d.d, d.lo, d.hi); err != nil {
			return err
		}
	}
	if o.BlobIdle > o.BlobTimeout {
		return errors.New("keywire: state Options.BlobIdle must be at most BlobTimeout")
	}
	return nil
}

// collDecl is a declared collection, defaults taken.
type collDecl struct {
	Collection
	limits stateshared.Limits // shared only
}

// sharedColl is a shared collection as the State holds it.
type sharedColl struct {
	decl  *collDecl
	index *stateshared.Index
	// open is set once loaded and readable; err is why it is not.
	open bool
	err  error
	// gen is the feed generation it was last validated at: open, its
	// replica; closed, what the store holds of it. 1 before attach.
	gen uint64
	// synced: one exchange covering it completed with an owner, or this
	// device is an owner.
	synced bool
}

// State is one device's replicated state: owned collections it serves or
// mirrors, and shared collections it participates in.
type State struct {
	observeBatch bool
	// syncCompress is set when a shared collection is declared
	// compressed: the sync exchanges this State opens ask for compression.
	syncCompress bool
	opts         Options
	limits       Limits
	frame        int
	dec          *statewire.Decoder
	store        Store
	epoch        [16]byte
	live         *liveStore
	exact        map[string]*collDecl
	prefixs      []*collDecl // owned prefixes, longest first
	shared       map[string]*sharedColl
	names        []string // shared collection names, ascending
	feeds        feeds
	tails        tails
	// wireLimits bound the shape of any shared entry a peer sends.
	wireLimits stateshared.Limits

	reg registrations

	auth     *authorizer
	rechecks rechecks

	// update serializes updates, merges and discards, from staging to
	// publishing. It is taken before mu, never while holding it.
	update sync.Mutex

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	// serving counts the streams being served.
	serving atomic.Int32

	mu       sync.Mutex
	stopErr  error
	closed   bool
	attached bool
	ready    bool
	self     keywire.Key
	feed     roleFeed
	wake     map[string]*waker
	views    chan struct{}
	conns    map[*keywire.Conn]*connSync
	push     *time.Timer

	cmd commands

	querying chan struct{}
	reading  chan struct{}
	writing  chan struct{}
	// blobTimeout and blobIdle are Options' BlobTimeout and BlobIdle; tests
	// shorten them past their bounds.
	blobTimeout, blobIdle time.Duration
}

// Open opens a State over opts.Store. Its shared collections stay closed
// until the State's extension is attached (Extension).
func Open(ctx context.Context, opts Options) (*State, error) {
	if err := opts.withDefaults(); err != nil {
		return nil, err
	}
	limits, err := opts.Limits.WithDefaults()
	if err != nil {
		return nil, err
	}
	s := &State{
		opts: opts, limits: limits, store: opts.Store, observeBatch: observe.Wants(opts.Observer, "state.batch"),
		exact: map[string]*collDecl{}, shared: map[string]*sharedColl{},
		wake: map[string]*waker{}, conns: map[*keywire.Conn]*connSync{},
		querying: make(chan struct{}, limits.Querying), writing: make(chan struct{}, limits.Writing),
		reading:     make(chan struct{}, limits.Reading),
		blobTimeout: opts.BlobTimeout, blobIdle: opts.BlobIdle,
	}
	s.reg.init()
	s.auth = newAuthorizer(&s.opts, limits)
	s.rechecks.streams = map[*guard]struct{}{}
	s.rechecks.cur = revs{roster: 1}
	if err := s.declare(opts.Collections); err != nil {
		return nil, err
	}
	if err := s.declareFeeds(opts.Feeds); err != nil {
		return nil, err
	}
	var sharedLimits []SharedLimits
	for _, name := range s.names {
		sharedLimits = append(sharedLimits, s.shared[name].decl.Shared)
	}
	if s.frame, err = frameBound(limits, sharedLimits); err != nil {
		return nil, err
	}
	s.wireLimits = stateshared.Limits{MaxID: limits.MaxName, MaxValue: limits.MaxValue}
	s.dec = statewire.NewDecoder(statewire.Counts{PageEntries: limits.PageEntries, MaxCollections: limits.MaxCollections})
	if s.live, err = newLiveStore(limits); err != nil {
		return nil, err
	}
	if s.epoch, err = s.store.Open(ctx); err != nil {
		return nil, err
	}
	if err := s.cmd.open(ctx, s); err != nil {
		return nil, err
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	if s.feeds.aged {
		s.wg.Add(1)
		go s.sweepFeeds()
	}
	return s, nil
}

func (s *State) declare(cols []Collection) error {
	l := s.limits
	for _, c := range cols {
		d := &collDecl{Collection: c}
		switch c.Mode {
		case Owned:
			if c.Participants != 0 || c.Shared != (SharedLimits{}) || c.Allow != nil {
				return fmt.Errorf("keywire: state collection %q is owned: Participants, Shared and Allow are for shared ones", c.Name)
			}
			if c.Storage > Live {
				return fmt.Errorf("keywire: state collection %q has an unknown Storage", c.Name)
			}
			if err := checkAccess(c.Access, true); err != nil {
				return fmt.Errorf("keywire: state collection %q: %w", c.Name, err)
			}
			if c.Access&Local != 0 {
				return fmt.Errorf("keywire: state collection %q: only commands and queries take Local", c.Name)
			}
			if d.Access == NoPeers && c.View != nil {
				return fmt.Errorf("keywire: state collection %q: a View serves peers, and NoPeers has none", c.Name)
			}
			if err := (intBound{"Tombstones", &d.Tombstones, 10000, 1, 1<<32 - 1}).check(); err != nil {
				return err
			}
			if !c.Prefix && !stateshared.ValidName(c.Name, l.MaxName) || c.Prefix && c.Name != "" && !stateshared.ValidName(c.Name, l.MaxName) {
				return fmt.Errorf("keywire: state collection name %q is not a name", c.Name)
			}
		case Shared:
			if c.Prefix || c.Storage != Persistent || c.Access != 0 || c.View != nil || c.Tombstones != 0 {
				return fmt.Errorf("keywire: state collection %q is shared: an exact name, persistent, with no Access, View or Tombstones", c.Name)
			}
			if c.Participants > Admitted {
				return fmt.Errorf("keywire: state collection %q has unknown Participants", c.Name)
			}
			if !stateshared.ValidName(c.Name, l.MaxName) {
				return fmt.Errorf("keywire: state collection name %q is not a name", c.Name)
			}
			sl, err := c.Shared.withDefaults(l)
			if err != nil {
				return err
			}
			d.Shared, d.limits = sl, sl.index()
			s.syncCompress = s.syncCompress || c.Compress
		default:
			return fmt.Errorf("keywire: state collection %q needs a Mode", c.Name)
		}
		if c.Prefix {
			for _, p := range s.prefixs {
				if p.Name == c.Name {
					return fmt.Errorf("keywire: state collection prefix %q is declared twice", c.Name)
				}
			}
			s.prefixs = append(s.prefixs, d)
			continue
		}
		if s.exact[c.Name] != nil {
			return fmt.Errorf("keywire: state collection %q is declared twice", c.Name)
		}
		s.exact[c.Name] = d
		if c.Mode == Shared {
			s.shared[c.Name] = &sharedColl{decl: d, err: ErrNotReady, gen: 1}
			s.names = append(s.names, c.Name)
		}
	}
	if len(s.names) > l.MaxCollections {
		return fmt.Errorf("keywire: at most %d shared state collections", l.MaxCollections)
	}
	slices.Sort(s.names)
	slices.SortFunc(s.prefixs, func(a, b *collDecl) int { return len(b.Name) - len(a.Name) })
	for _, name := range s.names {
		for _, p := range s.prefixs {
			if strings.HasPrefix(name, p.Name) {
				return fmt.Errorf("keywire: shared state collection %q matches the owned prefix %q", name, p.Name)
			}
		}
	}
	return nil
}

// decl is the declaration name falls under.
func (s *State) decl(name string) (*collDecl, error) {
	if !stateshared.ValidName(name, s.limits.MaxName) {
		return nil, fmt.Errorf("%w: %q is not a collection name", ErrNotFound, name)
	}
	if d := s.exact[name]; d != nil {
		return d, nil
	}
	for _, p := range s.prefixs {
		if strings.HasPrefix(name, p.Name) {
			return p, nil
		}
	}
	return nil, fmt.Errorf("%w: no collection %q", ErrNotFound, name)
}

// stopped is the error calls fail with once the State stopped or closed.
func (s *State) stopped() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stoppedLocked()
}

func (s *State) stoppedLocked() error {
	if s.closed {
		return ErrStopped
	}
	return s.stopErr
}

// stop stops the State: every stream ends, every later call fails
// ErrStopped. It is how a State answers what it cannot serve through.
func (s *State) stop(cause error) {
	s.mu.Lock()
	if s.stopErr == nil {
		s.stopErr = fmt.Errorf("%w: %w", ErrStopped, cause)
		for _, sc := range s.shared {
			sc.open, sc.err = false, ErrStopped
		}
	}
	s.wakeAllLocked()
	s.mu.Unlock()
	s.cancel()
}

// Close stops the State and closes its Store.
func (s *State) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	if s.push != nil {
		s.push.Stop()
	}
	conns := s.conns
	s.conns = map[*keywire.Conn]*connSync{}
	s.wakeAllLocked()
	s.mu.Unlock()
	for _, cs := range conns {
		cs.runner.stop()
	}
	s.cancel()
	s.wg.Wait()
	s.update.Lock()
	defer s.update.Unlock()
	return s.store.Close()
}

// Extension is the State's keywire Extension: pass it as one of
// Config.Extensions. It freezes the registrations. keywire.New attaches
// it once, last: the State then discards what this device's role
// forbids, loads its shared collections and opens them, so it is ready
// when New returns, and follows the role until the feed ends.
func (s *State) Extension() keywire.Extension {
	guests := s.reg.freeze()
	for _, d := range s.exact {
		guests = guests || d.Access&Guests != 0
	}
	for _, d := range s.prefixs {
		guests = guests || d.Access&Guests != 0
	}
	guests = guests || s.feedsGuests()
	return keywire.Extension{Service: s.opts.Service, Attach: s.attach, Serve: s.serve, Connected: s.connected, Ended: s.ended, Guests: guests}
}

// roleFeed is what a State reads of its keywire.RoleFeed.
type roleFeed interface {
	State() keywire.RoleState
	Changed() <-chan struct{}
}

func (s *State) attach(a keywire.Attachment) error {
	if a.Role == nil {
		return errors.New("keywire: a State needs a role feed")
	}
	return s.attachFeed(a.Self, a.Role)
}

// attachFeed attaches the State as self, following feed.
func (s *State) attachFeed(self keywire.Key, feed roleFeed) error {
	s.mu.Lock()
	if s.attached {
		s.mu.Unlock()
		return errors.New("keywire: a State attaches to one Network, once")
	}
	if err := s.stoppedLocked(); err != nil {
		s.mu.Unlock()
		return err
	}
	s.attached, s.self, s.feed = true, self, feed
	s.mu.Unlock()
	at := feed.State()
	s.rechecks.rw.Lock()
	s.rechecks.cur.roster = at.Roster
	s.rechecks.rw.Unlock()
	if err := s.openShared(context.Background()); err != nil {
		s.stop(err)
		return err
	}
	s.mu.Lock()
	s.ready = true
	s.mu.Unlock()
	s.wg.Add(1)
	go s.followRole(at.Generation)
	return nil
}

// role is this device's role as the State's feed reports it.
func (s *State) role() keywire.RoleState {
	s.mu.Lock()
	f := s.feed
	s.mu.Unlock()
	if f == nil {
		return keywire.RoleState{}
	}
	return f.State()
}

// Read reads rows of collection with version > after, as Store.ReadRows
// does, from the store the collection lives in.
func (s *State) Read(ctx context.Context, collection string, after uint64, limit, maxBytes int) (Page, error) {
	if limit < 1 || maxBytes < 1 {
		return Page{}, errors.New("keywire: state Read needs a limit and maxBytes of at least 1")
	}
	d, err := s.decl(collection)
	if err != nil {
		return Page{}, err
	}
	if err := s.stopped(); err != nil {
		return Page{}, err
	}
	return s.readRows(ctx, d, collection, after, limit, maxBytes)
}

func (s *State) readRows(ctx context.Context, d *collDecl, collection string, after uint64, limit, maxBytes int) (Page, error) {
	switch {
	case d.Mode == Shared:
		if err := s.sharedOpen(collection); err != nil {
			return Page{}, err
		}
		return s.store.ReadRows(ctx, collection, after, limit, maxBytes)
	case d.Storage == Live:
		return s.live.read(collection, after, limit, maxBytes), nil
	}
	return s.store.ReadRows(ctx, collection, after, limit, maxBytes)
}

// sharedOpen reports why collection cannot be read or written now, if it
// cannot.
func (s *State) sharedOpen(collection string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.stoppedLocked(); err != nil {
		return err
	}
	if sc := s.shared[collection]; !sc.open {
		return sc.err
	}
	return nil
}

// Get returns id's row of collection, if it has one that is not deleted.
// An owned persistent row is read in a store transaction that writes
// nothing.
func (s *State) Get(ctx context.Context, collection, id string) (Row, bool, error) {
	d, err := s.decl(collection)
	if err != nil {
		return Row{}, false, err
	}
	if err := s.stopped(); err != nil {
		return Row{}, false, err
	}
	var r Row
	var ok bool
	switch {
	case d.Mode == Shared:
		s.mu.Lock()
		sc := s.shared[collection]
		if !sc.open {
			err := sc.err
			s.mu.Unlock()
			return Row{}, false, err
		}
		e, found := sc.index.Get(id)
		s.mu.Unlock()
		if !found || e.Deleted {
			return Row{}, false, nil
		}
		return Row{ID: e.ID, Data: cloneData(e.Value), Stamp: Stamp{TimeMs: e.TimeMs, Counter: e.Counter, Writer: keywire.Key(e.Writer)}}, true, nil
	case d.Storage == Live:
		r, ok = s.live.get(collection, id)
	default:
		s.update.Lock()
		err = s.store.Update(ctx, func(tx StoreTx) error {
			var err error
			r, ok, err = tx.Get(collection, id)
			return err
		})
		s.update.Unlock()
		if err != nil {
			return Row{}, false, err
		}
	}
	if !ok || r.Deleted {
		return Row{}, false, nil
	}
	r.Data = cloneData(r.Data)
	return r, true, nil
}

// Watch follows collection in the local store from cursor from (nil for
// every live row), as a subscription does (spec/state.md, 2.2).
func (s *State) Watch(ctx context.Context, collection string, from *Cursor) (*Subscription, error) {
	d, err := s.decl(collection)
	if err != nil {
		return nil, err
	}
	if err := s.stopped(); err != nil {
		return nil, err
	}
	if d.Mode == Shared {
		if err := s.sharedOpen(collection); err != nil {
			return nil, err
		}
	}
	f := s.follower(d, collection, from, nil)
	closed := make(chan struct{})
	f.closed = closed
	return &Subscription{next: f.next, close: func() error { close(closed); return nil }}, nil
}

// Cursor is a subscription's position: a version of the store whose
// history Epoch names.
type Cursor struct {
	Epoch [16]byte
	Seq   uint64
}

// Batch is rows a subscription brings: with Reset, every row the reader
// holds that is not sent before the next Synced batch no longer exists.
type Batch struct {
	Reset, Synced bool
	Rows          []Row
	Cursor        Cursor
	// more: rows beyond the batch follow at once.
	more bool
}

// Subscription follows one collection.
type Subscription struct {
	next  func(ctx context.Context) (Batch, error)
	close func() error
	once  sync.Once
	err   error
}

// Next returns the next batch.
func (s *Subscription) Next(ctx context.Context) (Batch, error) { return s.next(ctx) }

// Close ends the subscription; a Next waiting returns ErrClosed.
func (s *Subscription) Close() error {
	s.once.Do(func() { s.err = s.close() })
	return s.err
}

// waker is the channel closed at the next change of one key, and how many
// wait on it: the last to stop waiting drops it, so the map holds only
// keys someone waits on now.
type waker struct {
	ch chan struct{}
	n  int
}

var noRelease = func() {}

// wakeKey is the channel closed at the next change of key, and the call
// that ends the wait; the caller makes it on every path.
func (s *State) wakeKey(key string) (<-chan struct{}, func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stoppedLocked() != nil {
		ch := make(chan struct{})
		close(ch)
		return ch, noRelease
	}
	w := s.wake[key]
	if w == nil {
		w = &waker{ch: make(chan struct{})}
		s.wake[key] = w
	}
	w.n++
	return w.ch, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if w.n--; w.n == 0 && s.wake[key] == w {
			delete(s.wake, key)
		}
	}
}

// viewWake is the one channel every subscription read through a View
// waits on.
func (s *State) viewWake() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.views == nil {
		s.views = make(chan struct{})
	}
	return s.views
}

// notify wakes the subscribers of keys, and every subscription read
// through a View.
func (s *State) notify(keys ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range keys {
		if w := s.wake[k]; w != nil {
			close(w.ch)
			delete(s.wake, k)
		}
	}
	if len(keys) > 0 && s.views != nil {
		close(s.views)
		s.views = nil
	}
}

func (s *State) wakeAllLocked() {
	for k, w := range s.wake {
		close(w.ch)
		delete(s.wake, k)
	}
	if s.views != nil {
		close(s.views)
		s.views = nil
	}
}

// ViewsChanged wakes every subscription, of rows and of logs, to read
// again, for changes of what a peer may see that are outside the Store
// and the logs, such as a grant ending. Whether a peer may still
// subscribe at all is Reauthorize's.
func (s *State) ViewsChanged() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stoppedLocked() == nil {
		s.wakeAllLocked()
	}
}

// LogChanged wakes the subscribers of log.
func (s *State) LogChanged(log string) { s.notify(logKey(log)) }

func validName(name string, max int) bool { return stateshared.ValidName(name, max) }

func rowsKey(collection string) string { return "r/" + collection }
func logKey(log string) string         { return "l/" + log }
