package state

import (
	"context"
	"errors"
	"fmt"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/statepb"
	"github.com/openvandra/keywire/go/internal/statewire"
	"github.com/openvandra/keywire/go/observe"
)

// Reset codes of a State's streams.
const (
	codeInvalid  = 0 // a message breaking the protocol
	codeRefused  = 1 // too many exchanges, or a State that cannot serve
	codeNotReady = 2 // a shared stream before the State is ready
	codeSlow     = 3 // a feed subscriber that took no batch for FeedStall
)

// failure is a refusal the client is told of with a Failure; reason, if
// set, is why, which only observers learn.
type failure struct {
	code, msg string
	reason    error
	// reset: the refusal comes while a frame may be half written, so the
	// stream is reset, code 1, rather than told.
	reset bool
	// refusal marks the State's own authorization refusal, with its fixed
	// message: set only by errForbidden and forbidden, never by what an
	// application returns, whatever its code.
	refusal bool
	// uncommitted marks a command's failure known to have committed
	// nothing under its key: its handler failed, or never started, while
	// the command held its key. Only such a command's failure may become
	// timeout at its deadline (late).
	uncommitted bool
}

func (f *failure) Error() string { return "keywire: state " + f.code + ": " + f.msg }

// why is the error observers are told refused a request.
func (f *failure) why() error {
	if f.reason != nil {
		return f.reason
	}
	return f
}

var (
	errForbidden = &failure{code: "forbidden", msg: "this peer may not make this request", refusal: true}
	errBusy      = &failure{code: "busy", msg: "the Node is serving as many of these as it can; try again"}
	errConflict  = &failure{code: "conflict", msg: "the command id was used for another command"}
	// errIndeterminate answers a command whose commit may or may not have
	// kept its outcome: the client cannot tell whether it ran.
	errIndeterminate = &failure{code: "indeterminate", msg: "the Node cannot tell whether the command committed"}
)

func badRequest(msg string) error { return &failure{code: "bad_request", msg: msg} }
func notFound(msg string) error   { return &failure{code: "not_found", msg: msg} }

// failInternal is the failure an error the client may not see becomes.
func failInternal(err error) error {
	var f *failure
	if errors.As(err, &f) {
		return f
	}
	// A source's refusal is told as it gave it.
	var rej *Rejection
	if errors.As(err, &rej) && validCode(rej.Code) && validMessage(rej.Message) {
		return &failure{code: rej.Code, msg: rej.Message}
	}
	return &failure{code: "internal", msg: "the request failed"}
}

// conv is one stream of the service as its responder or opener speaks it:
// the first message each side sends carries the version.
type conv struct {
	syncCounts  *syncObservation
	blob        *blobObservation
	server      *serverObservation
	observation *requestObservation
	st          *keywire.Stream
	r           *statewire.Reader
	w           *statewire.Writer
	wrote       bool
	// g, if set, guards every message sent: a request's guard
	// (guardRequest), under its context gctx.
	g    *guard
	gctx context.Context
	// read, if set, is called once a command's payload is read.
	read func()
	// due is the request's deadline once admitted (WithDeadline), zero
	// if none.
	due time.Time
}

func newConv(st *keywire.Stream, bound int, dec *statewire.Decoder) *conv {
	return &conv{st: st, r: statewire.NewReader(st, bound, dec), w: statewire.NewWriter(st, bound)}
}

// send sends env; on a guarded request only once its guard is checked at
// the current revisions, a refusal returning the forbidden failure and
// sending nothing.
func (x *conv) send(env *statepb.Envelope) (result error) {
	if x.server != nil {
		_, end := x.server.observer.Start(x.server.ctx, observe.Op{Name: "state.answer", Attrs: x.server.attrs})
		defer func() {
			x.server.wireFailure(result)
			end(observationEnd(x.server.ctx, result))
			if result == nil {
				x.server.sent(env)
			}
		}()
	}
	if x.g != nil {
		return x.g.pass(x.gctx, func() error { return x.sendNow(env) })
	}
	return x.sendNow(env)
}

// sendBy sends env as send does, by due if set: its wait for the guard
// ends with ctx, which ends at due (withDue), and its write at due. What
// a request ends with when that fails, overdue tells.
func (x *conv) sendBy(ctx context.Context, due time.Time, env *statepb.Envelope) (result error) {
	if due.IsZero() {
		return x.send(env)
	}
	if x.server != nil {
		var end observe.EndFunc
		ctx, end = x.server.observer.Start(ctx, observe.Op{Name: "state.answer", Attrs: x.server.attrs})
		defer func() { x.server.wireFailure(result); end(observationEnd(ctx, result)) }()
	}
	_ = x.st.SetWriteDeadline(due)
	defer func() { _ = x.st.SetWriteDeadline(time.Time{}) }()
	// Sent once handed to the connection: on a compressed stream, what
	// the encoder still holds is waited for, by the deadline too.
	send := func() error {
		if err := x.sendNow(env); err != nil {
			return err
		}
		return x.st.Drain()
	}
	if x.g != nil {
		return x.g.pass(ctx, send)
	}
	return send()
}

func (x *conv) sendNow(env *statepb.Envelope) error {
	if !x.wrote {
		env.Version, x.wrote = statewire.Version, true
	}
	err := x.w.Write(env)
	if err == nil && x.blob != nil {
		x.blob.frame(env)
	}
	if err == nil && x.syncCounts != nil {
		if b := env.GetSyncBatch(); b != nil {
			x.syncCounts.sent += int64(len(b.Entries))
		}
	}
	return err
}

// recv reads the next message, refusing a version where none belongs.
func (x *conv) recv(first bool) (*statepb.Envelope, error) {
	env, _, err := x.r.Read()
	if err != nil {
		return nil, err
	}
	if env.GetTrace() != nil {
		x.st.Reset(codeInvalid)
		return nil, errUnexpected
	}
	if first != (env.Version != 0) || first && env.Version != statewire.Version {
		return env, errVersion
	}
	if x.blob != nil {
		x.blob.frame(env)
	}
	if x.syncCounts != nil {
		if b := env.GetSyncBatch(); b != nil {
			x.syncCounts.received += int64(len(b.Entries))
		}
	}
	return env, nil
}

var errVersion = errors.New("keywire: a state message of another version")

func failureEnv(code, msg string) *statepb.Envelope {
	return &statepb.Envelope{Body: &statepb.Envelope_Failure{Failure: &statepb.Failure{Code: code, Message: msg}}}
}

// serve handles a stream a peer opened.
func (s *State) serve(c *keywire.Conn, st *keywire.Stream) {
	if s.opts.Observer == nil {
		s.serveObserved(c, st, nil)
		return
	}
	report := newServerObservation(s.opts.Observer, s.ctx, c, st)
	report.wantBatch = s.observeBatch
	completed := false
	defer func() {
		if !completed {
			report.err = errObservationPanic
		}
		report.finish()
	}()
	s.serveObserved(c, st, report)
	completed = true
}

func (s *State) serveObserved(c *keywire.Conn, st *keywire.Stream, report *serverObservation) {
	s.mu.Lock()
	if s.closed || s.stopErr != nil {
		s.mu.Unlock()
		st.Reset(codeRefused)
		return
	}
	ready := s.ready
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()
	s.serving.Add(1)
	defer s.serving.Add(-1)
	base := s.ctx
	if report != nil {
		base = context.WithValue(report.ctx, observationClosingKey{}, s.ctx)
	}
	ctx, cancel := context.WithCancel(base)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { st.Reset(codeRefused) })
	defer stop()
	go func(ctx context.Context) {
		select {
		case <-c.Done():
			cancel()
		case <-ctx.Done():
		}
	}(ctx)
	// Nothing this State sends is compressed unless a declaration asks
	// for it, whatever the opener asked (spec/state.md, 5.5).
	st.SetWriteCompression(false)
	x := newConv(st, s.frame, s.dec)
	if report != nil {
		x.server = report
	}
	// The first message is read up to its payload, if it is a command,
	// query or channel open: what admits it is decided before any of the
	// payload is read (spec/state.md, 5.1).
	_ = st.SetReadDeadline(time.Now().Add(s.opts.RequestTimeout))
	h, err := x.r.ReadHead(s.limits.MaxName, statewire.VersionRequired)
	// A first message of another version is answered whatever its body:
	// the version comes first, and is read before the rest.
	if err == nil && h.Version != 0 && h.Version != statewire.Version {
		if report != nil {
			report.err = errVersion
		}
		if s.opts.OnRefused != nil {
			s.opts.OnRefused(c.Peer(), "", "version", fmt.Errorf("keywire: a state request of version %d", h.Version))
		}
		_ = st.SetWriteDeadline(time.Now().Add(s.opts.RequestTimeout))
		_ = x.send(&statepb.Envelope{Body: &statepb.Envelope_Failure{Failure: &statepb.Failure{Code: "version",
			Message: fmt.Sprintf("this State speaks version %d", statewire.Version), Supported: []uint32{statewire.Version}}}})
		_ = st.Close()
		return
	}
	if err != nil || h.Version == 0 {
		if report != nil {
			report.err = err
			if err == nil {
				report.err = errInvalid
			}
		}
		st.Reset(codeInvalid)
		return
	}
	// A trace and its request share the deadline established above.
	var tc observe.TraceContext
	if h.Body == statewire.BodyTrace {
		trace, readErr := h.Rest()
		if readErr == nil {
			tc = observe.TraceContext{Parent: trace.GetTrace().GetParent(), State: trace.GetTrace().GetState()}
			readErr = observe.CheckTrace(tc)
		}
		if readErr == nil {
			h, readErr = x.r.ReadHead(s.limits.MaxName, statewire.VersionForbidden)
			if readErr == nil && !statewire.Request(h.Body) {
				readErr = errInvalid
			}
		}
		if readErr != nil {
			if report != nil {
				report.err = readErr
			}
			st.Reset(codeInvalid)
			return
		}
	}
	_ = st.SetReadDeadline(time.Time{})
	// env is the whole request, unless its payload is still to read.
	var env *statepb.Envelope
	if !h.Deferred() {
		env, _ = h.Rest()
	}
	if s.opts.Observer != nil && tc.Parent != "" {
		peer := c.Peer()
		role := ""
		switch peer.Role {
		case keywire.RoleOwner:
			role = "owner"
		case keywire.RoleMember:
			role = "member"
		case keywire.RoleService:
			role = "service"
		case keywire.RoleGuest:
			role = "guest"
		}
		ctx = s.opts.Observer.Extract(ctx, tc, observe.Peer{Key: peer.Key, Role: role})
		report.trace = true
	}
	if report != nil {
		ctx = report.received(ctx, h, env)
		if env.GetReadBlob() != nil || env.GetWriteBlob() != nil {
			x.blob = &blobObservation{from: env.GetReadBlob().GetFrom()}
			report.blob = x.blob
		}
	}
	peer := c.Peer()
	var role Access
	if peer.Role == keywire.RoleGuest {
		role = Guests
	} else {
		// Access, Authorize and handlers see the peer as the roster admits
		// it now, its role and application, not as at the handshake.
		now, ok := c.AdmittedPeer()
		if !ok {
			st.Reset(codeRefused)
			return
		}
		peer = now
		role = Members
		if peer.Role == keywire.RoleOwner {
			role = Nodes
		}
	}
	if open := env.GetSyncOpen(); open != nil {
		if role == Guests {
			if report != nil {
				report.err = errForbidden
				s.refused(ctx, "sync_open", "access", true)
			}
			st.Reset(codeRefused)
			return
		}
		if !ready {
			st.Reset(codeNotReady)
			return
		}
		s.serveSync(ctx, c, x, open)
		return
	}
	if h.Body == statewire.BodyCommand {
		// A command's answer goes out even if the State stops meanwhile:
		// a commit that stopped it is answered indeterminate, which the
		// client must hear rather than a reset it would resend after.
		// Until its payload is read, a stop still resets it.
		x.read = func() { stop() }
	}
	// A request's guard, if it took one, lasts until its answer is sent.
	defer func() {
		if x.g != nil {
			x.g.end()
		}
	}()
	name, err := s.serveOwned(ctx, c, x, peer, role, h, env)
	if report != nil {
		defer func() {
			if err != nil {
				report.err = err
			}
		}()
	}
	if report != nil && err != nil {
		report.err = err
		if errors.Is(err, errForbidden) && x.g == nil && !report.refusalReported {
			s.refused(ctx, report.kind(), "access", role == Guests)
		}
	}
	var f *failure
	// A refusal since the request's last check answers instead of what it
	// ended with: a refused peer is told nothing else, a rejection's
	// message included, whatever its code. Only the State's own refusal
	// goes as it is.
	told := errors.As(err, &f) && (f.refusal || f.reset)
	// A failure of a request's own, an application's included, goes by
	// its deadline, if any, or becomes the deadline's: its wait for the
	// check and its write end there.
	gctx := x.gctx
	if gctx == nil {
		gctx = ctx
	}
	dctx, cancelDue := withDue(gctx, x.due)
	defer cancelDue()
	bounded := !x.due.IsZero() && f != nil && !told && f != errTimedOut && f != errQueryTimeout
	command := h.Body == statewire.BodyCommand
	if x.g != nil && err != nil && !errors.Is(err, errInvalid) && !told {
		wctx := gctx
		if bounded {
			wctx = dctx
		}
		var refused *failure
		if _, werr := x.g.wait(wctx); errors.As(werr, &refused) {
			err, bounded = refused, false
		}
	}
	if bounded && pastDue(dctx) {
		err, bounded = late(f, command), false
	}
	switch {
	case errors.As(err, &f):
		if s.opts.OnRefused != nil {
			s.opts.OnRefused(peer, name, f.code, f.why())
		}
		if f.reset {
			st.Reset(codeRefused)
			return
		}
		// The answer is bounded like the request: a peer that leaves too
		// little credit for it and does not read is reset, code 1, once
		// RequestTimeout passes.
		_ = st.SetWriteDeadline(time.Now().Add(s.opts.RequestTimeout))
		// The State's own refusal is sent as it is; any other answer,
		// an application's included, guarded.
		send := x.send
		if f.refusal {
			send = x.sendNow
		}
		var err error
		if bounded {
			err = x.sendBy(dctx, x.due, failureEnv(f.code, f.msg))
			if l := overdue(dctx, err, late(f, command)); l != err {
				// The deadline came first, nothing of the answer sent or
				// some: the deadline's answer goes instead.
				errors.As(l, &f)
				if s.opts.OnRefused != nil {
					s.opts.OnRefused(peer, name, f.code, f.why())
				}
				if f.reset {
					st.Reset(codeRefused)
					return
				}
				_ = st.SetWriteDeadline(time.Now().Add(s.opts.RequestTimeout))
				err = x.send(failureEnv(f.code, f.msg))
			}
		} else {
			err = send(failureEnv(f.code, f.msg))
		}
		if refused := (*failure)(nil); errors.As(err, &refused) {
			// Refused just before the answer went: told forbidden.
			if s.opts.OnRefused != nil {
				s.opts.OnRefused(peer, name, refused.code, refused.why())
			}
			err = x.sendNow(failureEnv(refused.code, refused.msg))
		}
		if err != nil {
			st.Reset(codeRefused)
			return
		}
		_ = st.Close()
	case errors.Is(err, errInvalid):
		st.Reset(codeInvalid)
	case err != nil:
		st.Reset(codeRefused)
	default:
		_ = st.Close()
	}
}

// errInvalid is a request breaking the protocol, which resets its stream.
var errInvalid = errors.New("keywire: invalid state request")

// serveOwned serves a request of the owned kinds and returns the name it
// named, for observers: a command, query or channel open from its head h,
// its payload still to read, any other from env.
func (s *State) serveOwned(ctx context.Context, c *keywire.Conn, x *conv, peer keywire.Peer, role Access, h *statewire.Head, env *statepb.Envelope) (string, error) {
	if !s.servesOwned(c, role == Guests) {
		if s.opts.Observer != nil && x.server != nil {
			s.refused(ctx, x.server.kind(), "owner", role == Guests)
			x.server.refusalReported = true
		}
		return "", errForbidden
	}
	switch h.Body {
	case statewire.BodyCommand:
		return h.Name, s.serveCommand(ctx, c, x, peer, role, h)
	case statewire.BodyQuery:
		return h.Name, s.serveQuery(ctx, c, x, peer, role, h)
	case statewire.BodyOpenChannel:
		return h.Name, s.serveChannel(ctx, c, x, peer, role, h)
	}
	switch b := env.Body.(type) {
	case *statepb.Envelope_Info:
		return "", s.serveInfo(x)
	case *statepb.Envelope_Subscribe:
		return b.Subscribe.GetCollection(), s.serveSubscribe(ctx, c, x, peer, role, b.Subscribe)
	case *statepb.Envelope_SubscribeLog:
		return b.SubscribeLog.GetLog(), s.serveLog(ctx, c, x, peer, role, b.SubscribeLog)
	case *statepb.Envelope_ReadLog:
		return b.ReadLog.GetLog(), s.serveReadLog(ctx, c, x, peer, role, b.ReadLog)
	case *statepb.Envelope_ReadOutcome:
		return "", s.serveReadOutcome(ctx, c, x, peer, role, b.ReadOutcome)
	case *statepb.Envelope_SubscribeFeed:
		return b.SubscribeFeed.GetFeed(), s.serveFeed(ctx, c, x, peer, role, b.SubscribeFeed)
	case *statepb.Envelope_ReadFeed:
		return b.ReadFeed.GetFeed(), s.serveReadFeed(ctx, c, x, peer, role, b.ReadFeed)
	case *statepb.Envelope_ReadBlob:
		return b.ReadBlob.GetName(), s.serveReadBlob(ctx, c, x, peer, role, b.ReadBlob)
	case *statepb.Envelope_WriteBlob:
		return b.WriteBlob.GetPrefix(), s.serveWriteBlob(ctx, c, x, peer, role, b.WriteBlob)
	}
	return "", errInvalid
}

// servesOwned reports whether this device serves owned requests on c now:
// only an owner does, as its feed and, to a device, the connection's own
// admission say.
func (s *State) servesOwned(c *keywire.Conn, guest bool) bool {
	if s.role().Role != keywire.RoleOwner {
		return false
	}
	if !guest {
		if local, _, ok := c.Admitted(); !ok || local != keywire.RoleOwner {
			return false
		}
	}
	return true
}

// Info is what a Node tells of itself.
type Info struct {
	Version      uint32
	FrameBound   int
	OutcomeEpoch [16]byte
	// Limits holds those the wire carries: OutcomeAge, MaxOutcomes,
	// MaxName, MaxValue, MaxPayload, PageEntries, PageBytes, MaxQueryArgs,
	// MaxQueryResult, MaxChannelMessage, ChunkSize and MaxBlob.
	Limits Limits
}

func (s *State) serveInfo(x *conv) error {
	l := s.limits
	return x.send(&statepb.Envelope{Body: &statepb.Envelope_InfoResult{InfoResult: &statepb.Info{
		Versions: []uint32{statewire.Version}, FrameBound: uint64(s.frame), OutcomeEpoch: s.cmd.epoch[:],
		OutcomeAgeMs: uint64(l.OutcomeAge.Milliseconds()), MaxOutcomes: uint64(l.MaxOutcomes),
		MaxName: uint64(l.MaxName), MaxValue: uint64(l.MaxValue), MaxPayload: uint64(l.MaxPayload),
		PageEntries: uint64(l.PageEntries), PageBytes: uint64(l.PageBytes),
		MaxQueryArgs: uint64(l.MaxQueryArgs), MaxQueryResult: uint64(l.MaxQueryResult),
		MaxChannelMessage: uint64(l.MaxChannelMessage), MaxBlob: l.MaxBlob, ChunkSize: uint64(l.ChunkSize),
	}}})
}

// until returns a context that ends when the opener closes or resets
// the stream, which is how it ends a subscription; a message it sends
// meanwhile breaks the protocol.
func until(ctx context.Context, x *conv) (context.Context, *bool) {
	ctx, cancel := context.WithCancel(ctx)
	broke := new(bool)
	go func() {
		defer cancel()
		if _, _, err := x.r.Read(); err == nil {
			*broke = true
			x.st.Reset(codeInvalid)
		}
	}()
	return ctx, broke
}

func (s *State) serveSubscribe(ctx context.Context, c *keywire.Conn, x *conv, peer keywire.Peer, role Access, req *statepb.Subscribe) error {
	name := req.GetCollection()
	d, err := s.decl(name)
	if err != nil || d.Mode != Owned {
		return notFound("no collection " + name)
	}
	if d.Access&role == 0 {
		return errForbidden
	}
	var from *Cursor
	if c := req.GetCursor(); c != nil {
		if len(c.GetEpoch()) != 16 {
			return errInvalid
		}
		from = &Cursor{Epoch: [16]byte(c.GetEpoch()), Seq: c.GetSeq()}
	}
	x.st.SetWriteCompression(d.Compress)
	g, ctx := s.guard(ctx, c, x.st, peer, KindSubscribe, name, func() Access { return d.Access })
	defer g.end()
	f := s.follower(d, name, from, &peer)
	ctx, _ = until(ctx, x)
	subscribed := false
	for {
		at, err := g.wait(ctx)
		if err != nil {
			return refusedOrNil(err)
		}
		// Read for the peer as the check just passed found it, its role
		// now. The cursor advances only with a batch taken for the
		// transport: one a raise drops is read again from where it was.
		peer = g.current()
		was := *f
		b, err := f.next(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return refusedOrNil(g.why(ctx))
			}
			if f := rejection(err); f != nil {
				return f
			}
			return failInternal(err)
		}
		if !subscribed && s.opts.OnSubscribed != nil {
			s.opts.OnSubscribed(peer, name)
		}
		subscribed = true
		m := &statepb.RowBatch{Reset_: b.Reset, Synced: b.Synced, Cursor: &statepb.Cursor{Epoch: b.Cursor.Epoch[:], Seq: b.Cursor.Seq}}
		m.More = b.more
		m.Rows = make([]*statepb.Row, len(b.Rows))
		for i, r := range b.Rows {
			m.Rows[i] = &statepb.Row{Id: r.ID, Version: r.Version, Data: r.Data, Deleted: r.Deleted}
		}
		taken, err := g.write(at, func() error { return x.send(&statepb.Envelope{Body: &statepb.Envelope_Rows{Rows: m}}) })
		if !taken {
			*f = was
			continue
		}
		if err != nil {
			return nil
		}
	}
}

func (s *State) serveReadOutcome(ctx context.Context, c *keywire.Conn, x *conv, peer keywire.Peer, role Access, req *statepb.ReadOutcome) error {
	if len(req.GetId()) != 16 {
		return errInvalid
	}
	st, result, err := s.readOutcome(ctx, role, CommandKey{Peer: peer.Key, ID: [16]byte(req.GetId())}, func(name string, access Access) error {
		_, err := s.guardRequest(ctx, c, x, peer, KindReadOutcome, name, access)
		return err
	})
	if err != nil {
		return err
	}
	res := &statepb.OutcomeResult{OutcomeEpoch: st.Epoch[:]}
	switch st.State {
	case OutcomePending:
		res.Outcome = &statepb.OutcomeResult_Pending{Pending: &statepb.OutcomePending{}}
	case OutcomeAccepted:
		res.Digest = st.Digest[:]
		res.Outcome = &statepb.OutcomeResult_Accepted{Accepted: &statepb.Accepted{Result: result}}
	case OutcomeRejected:
		res.Digest = st.Digest[:]
		res.Outcome = &statepb.OutcomeResult_Rejected{Rejected: &statepb.Rejected{Code: st.Code, Message: st.Message}}
	default:
		res.Outcome = &statepb.OutcomeResult_Unknown{Unknown: &statepb.OutcomeUnknown{}}
	}
	return x.send(&statepb.Envelope{Body: &statepb.Envelope_OutcomeResult{OutcomeResult: res}})
}

// serveCommand serves a command from its head h: Access and Authorize,
// then its admission, before its payload is read.
func (s *State) serveCommand(ctx context.Context, c *keywire.Conn, x *conv, peer keywire.Peer, role Access, h *statewire.Head) error {
	if len(h.ID) != 16 {
		return errInvalid
	}
	name, id := h.Name, [16]byte(h.ID)
	reg, out, err := s.commandFor(role, name, func(access Access) error {
		_, err := s.guardRequest(ctx, c, x, peer, KindCommand, name, access)
		return err
	})
	var due time.Time
	if err == nil && reg != nil {
		var env *statepb.Envelope
		var release func()
		// Admitted and read under the guard's context: a refusal before
		// the command starts ends it, nothing run.
		env, release, due, err = s.admitted(x.gctx, x, h, reg.admission, peer, name)
		if err != nil {
			return err
		}
		defer release()
		if x.gctx.Err() != nil {
			return errCancelled
		}
		// From here the command runs under the request's context, not its
		// guard's: a refusal while it runs withholds its answer, not its
		// commit. Its deadline, if any, bounds the handler, not the commit.
		out, err = s.runRegistered(ctx, peer, reg, id, name, env.GetCommand().GetPayload(), due)
	}
	if err != nil {
		return failInternal(err)
	}
	if out.Rejected && s.opts.OnRefused != nil {
		s.opts.OnRefused(peer, name, out.Code, &Rejection{Code: out.Code, Message: out.Message})
	}
	if x.server != nil {
		x.server.committed = true
		if out.Rejected {
			x.server.err = &Rejection{Code: out.Code, Message: out.Message}
		}
	}
	res := &statepb.CommandResult{Outcome: &statepb.CommandResult_Accepted{Accepted: &statepb.Accepted{Result: out.result}}}
	if out.Rejected {
		res.Outcome = &statepb.CommandResult_Rejected{Rejected: &statepb.Rejected{Code: out.Code, Message: out.Message}}
	}
	// An outcome not sent by the deadline is withheld, never answered
	// timeout: the command ran, and its client learns how by a read-back.
	actx, cancel := withDue(x.gctx, due)
	defer cancel()
	return overdue(actx, x.sendBy(actx, due, &statepb.Envelope{Body: &statepb.Envelope_CommandResult{CommandResult: res}}), nil)
}

// sendRequest emits optional validated propagation only on an opener's first
// message. sendNow assigns version to that message and none to the request.
func (x *conv) sendRequest(ctx context.Context, observer observe.Observer, req *statepb.Envelope) error {
	if observer != nil {
		tc := observer.Inject(ctx)
		if tc.Parent != "" && observe.CheckTrace(tc) == nil {
			if err := x.send(&statepb.Envelope{Body: &statepb.Envelope_Trace{Trace: &statepb.TraceContext{Parent: tc.Parent, State: tc.State}}}); err != nil {
				return err
			}
		}
	}
	return x.send(req)
}
