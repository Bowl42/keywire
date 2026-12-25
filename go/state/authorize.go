package state

import (
	"context"
	"errors"
	"sync"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/observe"
)

// Kind is a kind of request Authorize is asked about.
type Kind uint8

const (
	KindSubscribe Kind = iota + 1
	KindSubscribeLog
	KindReadLog
	KindCommand
	KindReadOutcome
	KindQuery
	KindReadBlob
	KindWriteBlob
	KindOpenChannel
	KindSubscribeFeed
	KindReadFeed
)

var kindNames = [...]string{"", "subscribe", "subscribe_log", "read_log", "command", "read_outcome", "query", "read_blob", "write_blob", "open_channel", "subscribe_feed", "read_feed"}

func (k Kind) String() string {
	if int(k) < len(kindNames) {
		return kindNames[k]
	}
	return "unknown"
}

// AuthRequest is what Authorize decides on: this peer, as the roster
// admits it now, making this kind of request about this name.
type AuthRequest struct {
	Peer keywire.Peer
	Kind Kind
	// Name is the collection, log, command, query, blob, write prefix or
	// channel named; for KindReadOutcome the command's name, or empty
	// when the id is unknown.
	Name string
}

// ErrTimeout is why a check AuthorizeTimeout passed on was refused.
var ErrTimeout = errors.New("keywire: state authorization took too long")

// errAuthQueueFull is why a check that found AuthorizeQueue full was
// refused.
var errAuthQueueFull = errors.New("keywire: state authorization queue full")

// forbidden is the refusal a peer is told of, with the reason observers
// are; the peer never learns it.
func forbidden(reason error) error {
	return &failure{code: errForbidden.code, msg: errForbidden.msg, reason: reason, refusal: true}
}

// authorizer runs the application's Authorize, bounded: at most cap(slots)
// callbacks at once, each holding its slot until it returns, and at most
// queue checks waiting for one (spec/state.md, section 6).
type authorizer struct {
	observer observe.Observer
	fn       func(ctx context.Context, r AuthRequest) error
	timeout  time.Duration
	slots    chan struct{}
	queue    int

	mu      sync.Mutex
	waiting int
	// running counts callbacks running, for tests.
	running int
}

func newAuthorizer(o *Options, l Limits) *authorizer {
	return &authorizer{observer: o.Observer, fn: o.Authorize, timeout: o.AuthorizeTimeout, slots: make(chan struct{}, l.Authorizing), queue: l.AuthorizeQueue}
}

// ask asks Authorize about r: nil if it allows, else the reason it is
// refused. One deadline, AuthorizeTimeout from now, covers the wait for a
// slot and the call; at it the check is refused at once, even if the
// callback still runs.
func (a *authorizer) ask(ctx context.Context, r AuthRequest) (result error) {
	if a.fn == nil {
		return nil
	}
	var end observe.EndFunc
	var queued time.Duration
	var began time.Time
	if a.observer != nil {
		op := observe.Op{Name: "state.authorize"}
		if link, ok := ctx.Value(authorizationLinkKey{}).(context.Context); ok {
			op.Links = []context.Context{link}
		}
		ctx, end = startObservation(a.observer, ctx, op)
		began = time.Now()
		defer func() {
			if queued == 0 {
				queued = time.Since(began)
			}
			e := observationEnd(ctx, result)
			e.Attrs = append(e.Attrs, observe.D("queued", queued))
			if e.Class == observe.ClassError {
				e.Class = observe.ClassRefused
			}
			end(e)
		}()
	}
	// The callback's context ends at the deadline, or once ask returns.
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	select {
	case a.slots <- struct{}{}:
	default:
		a.mu.Lock()
		if a.waiting >= a.queue {
			a.mu.Unlock()
			if a.observer != nil {
				a.observer.Event(ctx, observe.Event{Name: "state.busy", Attrs: []observe.Attr{observe.MS("limit", "authorize_queue"), observe.MS("kind", r.Kind.String())}})
			}
			return errAuthQueueFull
		}
		a.waiting++
		a.mu.Unlock()
		var err error
		select {
		case a.slots <- struct{}{}:
		case <-ctx.Done():
			err = timeoutOr(ctx)
		}
		a.mu.Lock()
		a.waiting--
		a.mu.Unlock()
		if err != nil {
			return err
		}
	}
	if end != nil {
		queued = time.Since(began)
	}
	a.mu.Lock()
	a.running++
	a.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		err := a.call(ctx, r)
		a.mu.Lock()
		a.running--
		a.mu.Unlock()
		<-a.slots
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil && ctx.Err() != nil {
			// A pass that came after the deadline is not taken.
			return timeoutOr(ctx)
		}
		return err
	case <-ctx.Done():
		return timeoutOr(ctx)
	}
}

// call runs Authorize, a panic in it refusing.
func (a *authorizer) call(ctx context.Context, r AuthRequest) (err error) {
	var panicked bool
	if a.observer != nil {
		var end observe.EndFunc
		ctx, end = startObservation(a.observer, ctx, observe.Op{Name: "state.authorize.callback", Root: true, Links: []context.Context{ctx}})
		defer func() {
			e := observationEnd(ctx, err)
			if panicked {
				e.Class, e.Detail = observe.ClassError, "panic"
			}
			if err != nil && !panicked {
				e.Class = observe.ClassRefused
			}
			end(e)
		}()
	}
	defer func() {
		if recover() != nil {
			panicked = true
			err = errors.New("keywire: state Authorize panicked")
		}
	}()
	return a.fn(ctx, r)
}

func timeoutOr(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrTimeout
	}
	return ctx.Err()
}

// guardRequest registers a request of peer on c, already admitted by
// access, as a guarded stream, and waits for its first check, which is the
// request's: from then on every message x sends goes only once the request
// is checked at the current revisions, as a subscription's batches do, and
// Reauthorize waits for it. It returns the request's context, which a
// refusal ends; serve ends the guard once the answer is sent. Each request
// is a stream the State serves, which Limits.ExtensionStreams bounds on
// each connection, as it bounds subscriptions.
func (s *State) guardRequest(ctx context.Context, c *keywire.Conn, x *conv, peer keywire.Peer, kind Kind, name string, access Access) (context.Context, error) {
	g, gctx := s.guard(ctx, c, x.st, peer, kind, name, func() Access { return access })
	x.g, x.gctx = g, gctx
	if _, err := g.wait(gctx); err != nil {
		return nil, err
	}
	return gctx, nil
}

// revs are a stream's check revisions: the role feed's roster count and the
// State's authorization revision.
type revs struct{ roster, auth uint64 }

// rechecks are the State's open streams, checked again whenever the
// roster changes or Reauthorize is called.
type rechecks struct {
	// rw is the revision lock: raised under its write half; tested, with
	// the frame taken for the transport, under its read half.
	rw  sync.RWMutex
	cur revs // under rw

	mu      sync.Mutex
	streams map[*guard]struct{}
	// raised, if set, runs after a raise and before the lock is let go;
	// taking, before a stream tests and takes a frame. For tests.
	raised, taking func()
}

// guard is one open subscription, log subscription or channel, or one
// request in progress whose answer is still to go (guardRequest): it sends
// nothing unless checked at the current revisions (spec/state.md, section
// 6).
type guard struct {
	ctx    context.Context
	s      *State
	c      *keywire.Conn
	st     *keywire.Stream
	peer   keywire.Peer
	kind   Kind
	name   string
	access func() Access // the Access its registration states now
	cancel context.CancelCauseFunc

	mu      sync.Mutex
	checked revs // the revisions its last passed check was asked at
	// now is the peer as that check found it: its role now, which pages
	// read after it are read for.
	now      keywire.Peer
	passed   bool
	refused  error
	checking bool
	again    bool
	// writing: a frame taken is being written to the transport.
	writing bool
	changed chan struct{} // closed and replaced at each change of the above
	ended   chan struct{}
}

// guard registers a stream of peer on c, and asks its first check. The
// stream's ctx ends, with the refusal as cause, when a check refuses it.
func (s *State) guard(ctx context.Context, c *keywire.Conn, st *keywire.Stream, peer keywire.Peer, kind Kind, name string, access func() Access) (*guard, context.Context) {
	ctx, cancel := context.WithCancelCause(ctx)
	g := &guard{ctx: ctx, s: s, c: c, st: st, peer: peer, now: peer, kind: kind, name: name, access: access, cancel: cancel, changed: make(chan struct{}), ended: make(chan struct{})}
	r := &s.rechecks
	r.mu.Lock()
	r.streams[g] = struct{}{}
	r.mu.Unlock()
	g.schedule()
	return g, ctx
}

// end unregisters the stream.
func (g *guard) end() {
	r := &g.s.rechecks
	r.mu.Lock()
	delete(r.streams, g)
	r.mu.Unlock()
	g.mu.Lock()
	select {
	case <-g.ended:
	default:
		close(g.ended)
	}
	g.mu.Unlock()
	g.cancel(nil)
}

func (g *guard) signalLocked() {
	close(g.changed)
	g.changed = make(chan struct{})
}

// schedule asks a check unless one is asked; then the one asked is asked
// again once it returns.
func (g *guard) schedule() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.refused != nil {
		return
	}
	if g.checking {
		g.again = true
		return
	}
	g.checking = true
	go g.run()
}

// run asks checks until one passes at the revisions current when it was asked
// and still current, or one refuses.
func (g *guard) run() {
	r := &g.s.rechecks
	for {
		r.rw.RLock()
		asked := r.cur
		r.rw.RUnlock()
		now, err := g.check()
		r.rw.RLock()
		g.mu.Lock()
		switch {
		case err != nil:
			if g.s.opts.Observer != nil {
				stage := "authorize"
				if g.passed {
					stage = "recheck"
				}
				g.s.refused(g.ctx, g.kind.String(), stage, g.peer.Role == keywire.RoleGuest)
			}
			g.refused, g.checking = err, false
			g.signalLocked()
			writing := g.writing
			g.mu.Unlock()
			r.rw.RUnlock()
			// The stream ends forbidden, which its serve reports. A write
			// in progress, which flow control may hold up for as long as
			// the peer does not read, cannot be followed by a Failure: the
			// stream is reset instead.
			if writing {
				g.st.Reset(codeRefused)
			}
			g.cancel(errRefusedCheck)
			return
		case asked == r.cur:
			g.checked, g.passed, g.now = asked, true, now
			g.signalLocked()
		}
		again := g.again || asked != r.cur
		g.again = false
		if !again {
			g.checking = false
		}
		g.mu.Unlock()
		r.rw.RUnlock()
		if !again {
			return
		}
	}
}

// errRefusedCheck ends a stream whose check refused it.
var errRefusedCheck = errors.New("keywire: state stream refused at a check")

// check asks again whether the stream's peer may have it: this device
// still an owner, the peer's role now against the registration's Access,
// then Authorize.
func (g *guard) check() (keywire.Peer, error) {
	// This device serves owned streams only while it is an owner.
	if !g.s.servesOwned(g.c, g.peer.Role == keywire.RoleGuest) {
		return keywire.Peer{}, errForbidden
	}
	peer, role, ok := g.s.peerNow(g.c, g.peer)
	if !ok {
		return keywire.Peer{}, errForbidden
	}
	if g.access()&role == 0 {
		return keywire.Peer{}, errForbidden
	}
	select {
	case <-g.ended:
		return keywire.Peer{}, context.Canceled
	default:
	}
	ctx, cancel := context.WithCancel(g.authorizationContext())
	defer cancel()
	go func() {
		select {
		case <-g.ended:
			cancel()
		case <-ctx.Done():
		}
	}()
	return peer, g.s.auth.ask(ctx, AuthRequest{Peer: peer, Kind: g.kind, Name: g.name})
}

// current is the peer as the stream's last passed check found it: the
// role it holds now, for the pages read after that check.
func (g *guard) current() keywire.Peer {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.now
}

// state is the stream's check state under the current revisions: whether it is
// checked at it, why it was refused, and what changes it.
func (g *guard) stateLocked(cur revs) (bool, <-chan struct{}, error) {
	return g.passed && g.checked == cur, g.changed, g.refused
}

// wait waits until the stream is checked at the current revisions and returns
// those revisions, or why it never will be.
func (g *guard) wait(ctx context.Context) (revs, error) {
	r := &g.s.rechecks
	for {
		r.rw.RLock()
		cur := r.cur
		g.mu.Lock()
		ok, changed, refused := g.stateLocked(cur)
		g.mu.Unlock()
		r.rw.RUnlock()
		if refused != nil {
			return revs{}, forbidden(refused)
		}
		if ok {
			return cur, nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return revs{}, g.why(ctx)
		}
	}
}

// why is why a wait ended with ctx: the refusal, if a check refused.
func (g *guard) why(ctx context.Context) error {
	if errors.Is(context.Cause(ctx), errRefusedCheck) {
		g.mu.Lock()
		defer g.mu.Unlock()
		return forbidden(g.refused)
	}
	return ctx.Err()
}

// take runs give under the read half of the revision lock if the stream is
// still checked at at, the revisions the frame was made under, and reports
// whether it did. give runs under the stream's lock and must not block: it
// hands the frame on.
func (g *guard) take(at revs, give func()) bool {
	r := &g.s.rechecks
	if r.taking != nil {
		r.taking()
	}
	r.rw.RLock()
	defer r.rw.RUnlock()
	g.mu.Lock()
	defer g.mu.Unlock()
	ok, _, refused := g.stateLocked(r.cur)
	if !ok || refused != nil || r.cur != at {
		return false
	}
	give()
	return true
}

// write writes a frame made under at with send if the stream is still
// checked at at, and reports whether it took the frame. A refusal during
// the write resets the stream.
func (g *guard) write(at revs, send func() error) (bool, error) {
	if !g.take(at, func() { g.writing = true }) {
		return false, nil
	}
	err := send()
	g.mu.Lock()
	g.writing = false
	g.mu.Unlock()
	return true, err
}

// pass waits until the stream is checked at the current revisions, then
// writes with send under it.
func (g *guard) pass(ctx context.Context, send func() error) error {
	for {
		at, err := g.wait(ctx)
		if err != nil {
			return err
		}
		if taken, err := g.write(at, send); taken {
			return err
		}
	}
}

// raise raises one of the counters, which leaves every open stream
// unchecked, and asks each a check. It returns the streams open then.
func (s *State) raise(roster uint64, auth bool) []*guard {
	r := &s.rechecks
	r.rw.Lock()
	if roster > r.cur.roster {
		r.cur.roster = roster
	} else if !auth {
		r.rw.Unlock()
		return nil
	}
	if auth {
		r.cur.auth++
	}
	if r.raised != nil {
		r.raised()
	}
	r.rw.Unlock()
	r.mu.Lock()
	gs := make([]*guard, 0, len(r.streams))
	for g := range r.streams {
		gs = append(gs, g)
	}
	r.mu.Unlock()
	for _, g := range gs {
		g.schedule()
	}
	return gs
}

// Reauthorize has every open subscription, log subscription and channel,
// and every request whose answer is still to go (a read of a log, blob or
// outcome, a query, a command, a blob write), checked again, as if the
// roster had changed: none sends until its check passes, and one refused
// ends forbidden, sending nothing more. It returns once each stream and
// request open at the call has passed a check asked after it, or ended; a
// write the peer's flow control holds up does not hold it, as its check
// runs beside the write. If ctx ends first it returns ctx.Err(), and the
// checks go on (spec/state.md, 6).
func (s *State) Reauthorize(ctx context.Context) error {
	if err := s.stopped(); err != nil {
		return err
	}
	r := &s.rechecks
	gs := s.raise(0, true)
	r.rw.RLock()
	rev := r.cur.auth
	r.rw.RUnlock()
	for _, g := range gs {
		if err := g.passedSince(ctx, rev); err != nil {
			return err
		}
	}
	return nil
}

// passedSince waits until the stream passed a check at authorization
// revision rev or later, was refused, or ended.
func (g *guard) passedSince(ctx context.Context, rev uint64) error {
	for {
		g.mu.Lock()
		done := g.refused != nil || g.passed && g.checked.auth >= rev
		changed := g.changed
		g.mu.Unlock()
		if done {
			return nil
		}
		select {
		case <-changed:
		case <-g.ended:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// peerNow is the peer on c as the roster admits it now, its application and
// Node with it, and its role as an Access; false if it is admitted no longer.
func (s *State) peerNow(c *keywire.Conn, peer keywire.Peer) (keywire.Peer, Access, bool) {
	if peer.Role == keywire.RoleGuest {
		select {
		case <-c.Done():
			return peer, 0, false
		default:
		}
		return peer, Guests, true
	}
	now, ok := c.AdmittedPeer()
	if !ok {
		return peer, 0, false
	}
	if peer = now; peer.Role == keywire.RoleOwner {
		return peer, Nodes, true
	}
	return peer, Members, true
}

// Authorization retains the State lifetime and values. Link the request without
// inheriting its cancellation, deadline, or application values.
type authorizationLinkKey struct{}

func (g *guard) authorizationContext() context.Context {
	ctx := g.s.ctx
	if g.s.opts.Observer != nil {
		ctx = context.WithValue(ctx, authorizationLinkKey{}, g.ctx)
		if attrs := g.ctx.Value(observationAttrsKey{}); attrs != nil {
			ctx = context.WithValue(ctx, observationAttrsKey{}, attrs)
		}
	}
	return ctx
}
