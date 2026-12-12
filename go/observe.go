package keywire

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/Bowl42/keywire/go/internal/mux"
	"github.com/Bowl42/keywire/go/internal/wirepb"
	"github.com/Bowl42/keywire/go/observe"
	"github.com/coder/websocket"
)

var connectionIDs atomic.Uint64
var acquisitionIDs atomic.Uint64

// Race outcomes are private telemetry state, never cancellation causes visible
// to callers or their dial policies. Nested races retain their outer outcome.
type raceObservationKey struct{}
type raceObservation struct {
	won    atomic.Bool
	parent *raceObservation
}

func observeRace(ctx context.Context) (context.Context, *raceObservation) {
	parent, _ := ctx.Value(raceObservationKey{}).(*raceObservation)
	state := &raceObservation{parent: parent}
	return context.WithValue(ctx, raceObservationKey{}, state), state
}

func lostObservedRace(ctx context.Context) bool {
	state, _ := ctx.Value(raceObservationKey{}).(*raceObservation)
	for ; state != nil; state = state.parent {
		if state.won.Load() {
			return true
		}
	}
	return false
}

// ID is the connection's process-wide identifier, assigned to every
// connection whether or not an Observer is set. It is for correlation in
// observation only (spec/observe.md).
func (c *Conn) ID() uint64 { return c.id }

// connAttr is ID in decimal, the conn attribute.
func (c *Conn) connAttr() string { return strconv.FormatUint(c.id, 10) }

// ConnID is the ID of the connection carrying this stream; 0 for none.
// It is for correlation in observation only.
func (s *Stream) ConnID() uint64 {
	if s.conn == nil {
		return 0
	}
	return s.conn.id
}

// MuxID is the stream's id within its connection's multiplexer. It is for
// correlation in observation only.
func (s *Stream) MuxID() uint64 { return s.st.ID() }

// streamAttr is the stream attribute: ConnID and MuxID in decimal,
// joined by "/"; empty without a connection.
func (s *Stream) streamAttr() string {
	if s.conn == nil {
		return ""
	}
	return s.conn.connAttr() + "/" + strconv.FormatUint(s.st.ID(), 10)
}

func observedEndpoint(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	host := u.Host
	if u.Port() == "" {
		port := ""
		switch u.Scheme {
		case "ws", "http":
			port = "80"
		case "wss", "https":
			port = "443"
		}
		if port != "" {
			host = net.JoinHostPort(u.Hostname(), port)
		}
	}
	return u.Scheme + "://" + host
}
func observationEnd(ctx context.Context, err error) observe.End {
	e := observe.End{Class: observe.ClassOK, Err: err}
	switch {
	case err == nil:
	case errors.Is(err, ErrUnreachable):
		e.Class = observe.ClassUnreachable
	case errors.Is(err, context.Canceled):
		e.Class = observe.ClassCanceled
		cause := "caller"
		if lostObservedRace(ctx) {
			cause = "race"
		}
		e.Attrs = []observe.Attr{observe.MS("cause", cause)}
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, mux.ErrTimeout):
		e.Class = observe.ClassTimeout
	case errors.Is(err, ErrBusy), errors.Is(err, mux.ErrTooManyStreams):
		e.Class = observe.ClassBusy
	case errors.Is(err, ErrSelf), errors.Is(err, ErrRefused), errors.Is(err, ErrNotAdmitted), errors.Is(err, ErrNotExtension), errors.Is(err, ErrConflictedNode), errors.Is(err, ErrShareEnded):
		e.Class = observe.ClassRefused
	case errors.Is(err, ErrClosed), errors.Is(err, mux.ErrClosed), errors.Is(err, mux.ErrGoingAway), errors.Is(err, mux.ErrDrained):
		e.Class = observe.ClassClosed
	case errors.Is(err, ErrIncompatibleVersion), errors.Is(err, mux.ErrProtocol):
		e.Class = observe.ClassProtocol
	default:
		e.Class = observe.ClassError
		var ne net.Error
		var reset *mux.ResetError
		var closed websocket.CloseError
		if errors.As(err, &ne) || errors.As(err, &reset) || errors.As(err, &closed) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrClosedPipe) {
			e.Class = observe.ClassTransport
		}
	}
	if err != nil && e.Class == observe.ClassError {
		if state, ok := ctx.Value(handshakeObservationKey{}).(*handshakeObservation); ok {
			if value := state.class.Load(); value != 0 {
				e.Class = observe.Class(value - 1)
			}
		}
	}
	return e
}
func (n *Network) endObserved(ctx context.Context, err error) observe.End {
	e := observationEnd(ctx, err)
	if e.Class == observe.ClassCanceled {
		select {
		case <-n.done:
			e.Attrs = []observe.Attr{observe.MS("cause", "closing")}
		default:
		}
	}
	return e
}
func (n *Network) limitObserved(limit string, key Key) {
	n.cfg.Observer.Event(context.Background(), observe.Event{Name: "keywire.limit", Attrs: []observe.Attr{observe.MS("limit", limit), observe.S("peer", key.String())}})
}
func (c *Conn) terminalObserved(reason string) { c.terminal.CompareAndSwap(nil, &reason) }
func (c *Conn) routeObserved() string {
	if c.peer.Relayed {
		return "relayed"
	}
	if c.peer.Forwarded {
		return "forwarded"
	}
	return "direct"
}
func (c *Conn) attrsObserved() []observe.Attr {
	role := ""
	switch {
	case c.relay:
		role = "relay"
	case c.peer.Role == RoleOwner:
		role = "owner"
	case c.peer.Role == RoleMember:
		role = "member"
	case c.peer.Role == RoleGuest:
		role = "guest"
	}
	via := c.via
	if c.peer.Relayed || c.relay {
		via = observedEndpoint(via)
	}
	attrs := []observe.Attr{observe.S("conn", c.connAttr()), observe.S("peer", c.peer.Key.String()), observe.MS("route", c.routeObserved()), observe.MS("transport", c.transport), observe.MB("dialer", c.dialer), observe.S("via", via)}
	if role != "" {
		attrs = append(attrs, observe.MS("role", role))
	}
	return attrs
}
func (c *Conn) upObserved() {
	c.observer.Event(context.Background(), observe.Event{Name: "keywire.conn.up", Attrs: c.attrsObserved()})
}
func (c *Conn) endedObserved(reason string) {
	c.terminalObserved(reason)
	now := time.Now()
	c.endedAt.Store(&now)
}
func (c *Conn) downObserved() {
	reason := "error"
	if p := c.terminal.Load(); p != nil {
		reason = *p
	}
	end := c.endedAt.Load()
	lifetime := time.Duration(0)
	if end != nil {
		lifetime = max(0, end.Sub(c.since))
	}
	c.observer.Event(context.Background(), observe.Event{Name: "keywire.conn.down", Attrs: append(c.attrsObserved(), observe.MS("reason", reason), observe.D("lifetime", lifetime))})
}
func (n *Network) openObserved(ctx context.Context, key Key, service byte) (context.Context, func(*Stream, error)) {
	ctx, end := n.cfg.Observer.Start(ctx, observe.Op{Name: "keywire.stream.open", Attrs: []observe.Attr{observe.S("peer", key.String()), observe.MS("service", strconv.Itoa(int(service)))}})
	return ctx, func(st *Stream, err error) {
		e := n.streamOpenEnd(ctx, err)
		if st != nil {
			e.Attrs = append(e.Attrs, observe.S("stream", st.streamAttr()))
		}
		end(e)
	}
}

func (n *Network) observeConn(c *Conn, cfg *mux.Config) { n.cfg.observeConn(c, cfg) }
func (config Config) observeConn(c *Conn, cfg *mux.Config) {
	if config.Observer != nil {
		c.observer = config.Observer
		cfg.Observer = c.observer
		cfg.ConnID = c.connAttr()
		cfg.Peer = c.peer.Key.String()
		cfg.OnTerminal = c.endedObserved
	}
}

// The snapshot is bounded by the live connection set and drops departed
// peers on every notification. The caller holds n.mu.
func (n *Network) pathsObservedLocked() {
	next := make(map[Key]*Conn, len(n.conns))
	for c := range n.conns {
		if p := n.primaryLocked(c.peer.Key); p != nil {
			next[c.peer.Key] = p
		}
	}
	report := func(key Key, from, to *Conn) {
		if from == to {
			return
		}
		attrs := []observe.Attr{observe.S("peer", key.String())}
		for _, part := range []struct {
			name string
			c    *Conn
		}{{"from", from}, {"to", to}} {
			route, transport := "none", "none"
			if part.c != nil {
				route, transport = part.c.routeObserved(), part.c.transport
				attrs = append(attrs, observe.S(part.name+"_conn", part.c.connAttr()))
			}
			attrs = append(attrs, observe.MS(part.name, route), observe.MS(part.name+"_transport", transport))
		}
		n.cfg.Observer.Event(context.Background(), observe.Event{Name: "keywire.path.change", Attrs: attrs})
	}
	for key, old := range n.observedPrimary {
		report(key, old, next[key])
	}
	for key, c := range next {
		if n.observedPrimary[key] == nil {
			report(key, nil, c)
		}
	}
	n.observedPrimary = next
}

func (n *Network) forwardStatusObserved(c *Conn, target Key, status string) {
	attrs := []observe.Attr{observe.S("peer", c.peer.Key.String()), observe.MS("status", status)}
	if target != (Key{}) {
		attrs = append(attrs, observe.S("target", target.String()))
	}
	n.cfg.Observer.Event(context.Background(), observe.Event{Name: "keywire.forward.status", Attrs: attrs})
}
func (n *Network) replyForward(c *Conn, st *mux.Stream, target Key, status wirepb.ForwardStatus) {
	if n.cfg.Observer != nil {
		name := "refused"
		switch status {
		case wirepb.ForwardStatus_FORWARD_STATUS_OK:
			name = "ok"
		case wirepb.ForwardStatus_FORWARD_STATUS_NOT_ADMITTED:
			name = "not_admitted"
		case wirepb.ForwardStatus_FORWARD_STATUS_UNREACHABLE:
			name = "unreachable"
		case wirepb.ForwardStatus_FORWARD_STATUS_BUSY:
			name = "busy"
		}
		n.forwardStatusObserved(c, target, name)
	}
	st.ReplyAndClose(byte(status))
}

// Handshake classification travels separately from the returned error so that
// observation never changes the library's error identity or wrapping.
type handshakeObservationKey struct{}
type handshakeObservation struct{ class atomic.Uint32 }

func (n *Network) startObserved(ctx context.Context, op observe.Op) (context.Context, observe.EndFunc) {
	ctx, end := n.cfg.Observer.Start(ctx, op)
	switch op.Name {
	case "keywire.dial", "keywire.accept", "keywire.relay.register":
		ctx = context.WithValue(ctx, handshakeObservationKey{}, &handshakeObservation{})
	}
	return ctx, end
}

func handshakeError(ctx context.Context, class observe.Class, err error) error {
	if state, ok := ctx.Value(handshakeObservationKey{}).(*handshakeObservation); ok {
		state.class.Store(uint32(class) + 1)
	}
	return err
}

func (n *Network) connectEnd(ctx context.Context, err error) observe.End {
	e := n.endObserved(ctx, err)
	if err != nil && ctx.Err() != nil {
		e = n.endObserved(ctx, context.Canceled)
	}
	switch e.Class {
	case observe.ClassClosed:
		select {
		case <-n.done:
			e.Class = observe.ClassCanceled
			e.Attrs = []observe.Attr{observe.MS("cause", "closing")}
		default:
			e.Class = observe.ClassError
		}
	case observe.ClassTransport, observe.ClassProtocol, observe.ClassBusy, observe.ClassTimeout:
		e.Class = observe.ClassError
	}
	return e
}
func (n *Network) waitEnd(ctx context.Context, err error) observe.End {
	if err != nil && ctx.Err() != nil {
		return n.endObserved(ctx, context.Canceled)
	}
	e := n.endObserved(ctx, err)
	switch e.Class {
	case observe.ClassTransport, observe.ClassProtocol, observe.ClassBusy, observe.ClassTimeout:
		e.Class = observe.ClassError
	}
	return e
}
func (n *Network) streamOpenEnd(ctx context.Context, err error) observe.End {
	e := n.endObserved(ctx, err)
	if err != nil && ctx.Err() != nil {
		e = n.endObserved(ctx, context.Canceled)
	}
	if e.Class == observe.ClassTransport || e.Class == observe.ClassProtocol {
		e.Class = observe.ClassError
	}
	return e
}

func (n *Network) acceptEnd(ctx context.Context, err error) observe.End {
	e := n.endObserved(ctx, err)
	if e.Class == observe.ClassCanceled {
		e.Class = observe.ClassTransport
		e.Attrs = nil
	}
	return e
}
func (n *Network) rtcEnd(ctx context.Context, err error) observe.End {
	e := n.endObserved(ctx, err)
	if e.Class == observe.ClassClosed {
		select {
		case <-n.done:
			e.Class = observe.ClassCanceled
			e.Attrs = []observe.Attr{observe.MS("cause", "closing")}
		default:
			e.Class = observe.ClassError
		}
	}
	if e.Class == observe.ClassProtocol || e.Class == observe.ClassUnreachable {
		e.Class = observe.ClassError
	}
	return e
}

func (n *Network) dialEnd(ctx context.Context, err error) observe.End {
	e := n.endObserved(ctx, err)
	if err != nil && ctx.Err() != nil {
		e = n.endObserved(ctx, context.Canceled)
		e.Err = err
	}
	if e.Class == observe.ClassUnreachable {
		e.Class = observe.ClassTransport
	}
	if e.Class == observe.ClassClosed {
		select {
		case <-n.done:
			e.Class = observe.ClassCanceled
			e.Attrs = []observe.Attr{observe.MS("cause", "closing")}
		default:
			e.Class = observe.ClassTransport
		}
	}
	return e
}

type dialObservation struct {
	stage      string
	contextErr error
}

func (n *Network) finishDialObserved(ctx context.Context, err error, o *dialObservation) observe.End {
	reported := err
	if err != nil && o.contextErr != nil {
		reported = o.contextErr
	}
	e := n.dialEnd(ctx, reported)
	e.Attrs = append(e.Attrs, observe.MS("stage", o.stage))
	return e
}

// StreamRoute identifies the connection and mux stream at acquisition.
// Kind is direct, relayed, forwarded or unknown. Via and Second are exact
// configured origins only for locally dialed relayed connections. Treat
// them as sensitive input and redact them before logging or display.
type StreamRoute struct {
	ConnID uint64
	MuxID  uint64
	Kind   string
	Via    string
	Second string
}

// Route reports this stream's original carrier, even after close or a
// change of primary. It reads only immutable connection and stream fields.
func (s *Stream) Route() StreamRoute {
	if s == nil || s.conn == nil || s.st == nil {
		return StreamRoute{Kind: "unknown"}
	}
	c := s.conn
	r := StreamRoute{ConnID: c.ID(), MuxID: s.MuxID(), Kind: c.routeObserved()}
	if c.dialer && c.peer.Relayed {
		r.Via, r.Second = c.via, c.second
	}
	return r
}
