package keywire

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"

	"github.com/Bowl42/keywire/go/internal/mux"
	"github.com/Bowl42/keywire/go/internal/peers"
	"github.com/Bowl42/keywire/go/observe"
)

// dialVia connects to the device with key target through via, a
// connection to a forwarding Node or a relay session, end to end with
// target.
func (n *Network) dialVia(ctx context.Context, via *Conn, target Key) (result *Conn, resultErr error) {
	var observation *dialObservation
	if n.cfg.Observer != nil {
		route, at := "forwarded", via.peer.Key.String()
		if via.relay {
			route, at = "relayed", observedEndpoint(via.via)
		}
		var end observe.EndFunc
		ctx, end = n.startObserved(ctx, observe.Op{Name: "keywire.dial", Attrs: []observe.Attr{observe.S("peer", target.String()), observe.MS("route", route), observe.MS("transport", "stream"), observe.S("via", at)}})
		observation = &dialObservation{stage: "transport"}
		defer func() { end(n.finishDialObserved(ctx, resultErr, observation)) }()
	}
	return n.dialViaPath(ctx, via, target, observation)
}

// dialViaPath carries the candidate already observed by dialVia or dialRelayed.
func (n *Network) dialViaPath(ctx context.Context, via *Conn, target Key, o *dialObservation) (*Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, n.cfg.Limits.HandshakeTimeout)
	defer cancel()
	if o != nil {
		defer func() { o.contextErr = ctx.Err() }()
	}
	st, err := n.forwardTo(ctx, via, target)
	if err != nil {
		return nil, err
	}
	if o != nil {
		o.stage = "handshake"
	}
	c, err := n.dialForwarded(ctx, via, st, target)
	if o != nil && (c != nil || err == ErrClosed) {
		o.stage = "admission"
	}
	return c, err
}

// forwardTo asks via to forward a stream to target, and returns the stream
// once via has answered OK. A Node is asked for target's key; a relay,
// which knows only the Nodes registered at it, for the id this device's
// roster has for the Node target.
func (n *Network) forwardTo(ctx context.Context, via *Conn, target Key) (*mux.Stream, error) {
	if via.second != "" {
		return nil, ErrRefused
	}
	request := target[:]
	var name fmt.Stringer = target
	if via.relay {
		node, ok := n.cfg.Roster.NodeOf(target)
		if !ok {
			return nil, fmt.Errorf("%w: %s is no Node a relay forwards to", ErrNotAdmitted, target)
		}
		request, name = node[:], node
	}
	st, err := via.openServiceStream(ctx, 2)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { st.Reset(CodeCancel) })
	fail := func(err error) (*mux.Stream, error) {
		stop()
		st.Reset(CodeCancel)
		return nil, err
	}
	if _, err := st.Write(request); err != nil {
		return fail(err)
	}
	var status [1]byte
	if _, err := io.ReadFull(st, status[:]); err != nil {
		return fail(err)
	}
	if err := forwardError(status[0], name); err != nil {
		return fail(err)
	}
	if !stop() || ctx.Err() != nil {
		return fail(ctx.Err())
	}
	return st, nil
}

// dialForwarded dials target over st, a stream via forwards to it.
func (n *Network) dialForwarded(ctx context.Context, via *Conn, st *mux.Stream, target Key) (*Conn, error) {
	stop := context.AfterFunc(ctx, func() { st.Reset(CodeCancel) })
	defer stop()
	success := false
	defer func() {
		if !success {
			st.Reset(CodeCancel)
		}
	}()
	path := newFramedStream(st)
	// It carries a whole connection.
	st.Keep()
	hs, err := dialHandshake(ctx, path, n.cfg.App, n.cfg.Network, n.cfg.Keypair, target, n.cfg.Roster.Credentials(n.cfg.Keypair.Public), n.cfg.features())
	if err != nil {
		return nil, err
	}
	if !stop() || ctx.Err() != nil {
		return nil, ctx.Err()
	}
	peer := n.cfg.Roster.peer(target)
	peer.Forwarded = true
	peer.Relayed = via.relay
	origin := via.via
	if !via.relay {
		key := via.Peer().Key
		origin = hex.EncodeToString(key[:])
	}
	c := newConn(path, hs, peer, true, n.cfg.Limits, n.cfg.Roster, withOrigin(origin, ""), n.setupConn)
	c = n.track(c, false)
	if c == nil {
		return nil, ErrClosed
	}
	success = true
	return c, nil
}

// forwarders are the connections to owner Nodes, other than target, that
// a forward to target may be asked on: at most one to each Node, and at
// most peers.MaxOwners.
func (n *Network) forwarders(target Key) []*Conn {
	var vias []*Conn
	for _, owner := range n.cfg.Roster.Owners() {
		if len(vias) == peers.MaxOwners {
			break
		}
		if owner.Conflict || owner.NoiseKey == target || owner.NoiseKey == n.cfg.Keypair.Public {
			continue
		}
		if via := n.carrier(owner.NoiseKey); via != nil {
			vias = append(vias, via)
		}
	}
	return vias
}

// forwardAnswer retains the unobserved forwarding response representation.
type forwardAnswer struct {
	via *Conn
	st  *mux.Stream
	err error
}

type forwardObservation struct {
	ctx context.Context
	end observe.EndFunc
}

// Slots are allocated only while observing and published by the answer send.
// Each forwarder has exactly one attempt; vias bounds the lookup and storage.
func forwardObservationFor(vias []*Conn, slots []forwardObservation, via *Conn) *forwardObservation {
	if slots == nil {
		return nil
	}
	for i, candidate := range vias {
		if candidate == via {
			return &slots[i]
		}
	}
	return nil
}

// dialMember connects to target, a device that is no Node and so has no
// address, through a Node that holds a connection to it. It asks every
// Node it is connected to at once, at most peers.MaxOwners, and dials
// through the first that answers OK. If its handshake fails, another
// offer is tried. Once a handshake succeeds, later streams are reset.
func (n *Network) dialMember(ctx context.Context, target Key) (*Conn, error) {
	vias := n.forwarders(target)
	if len(vias) == 0 {
		return nil, fmt.Errorf("%w: %s: connected to no Node to forward through", ErrUnreachable, target)
	}
	ctx, cancel := context.WithTimeout(ctx, n.cfg.Limits.HandshakeTimeout)
	defer cancel()
	answers := make(chan forwardAnswer, len(vias))
	asking, stopAsking := context.WithCancel(ctx)
	defer stopAsking()
	var observations []forwardObservation
	var raceState *raceObservation
	if n.cfg.Observer != nil {
		observations = make([]forwardObservation, len(vias))
		asking, raceState = observeRace(asking)
	}
	for i, via := range vias {
		go func() {
			candidateCtx := asking
			var end observe.EndFunc
			if observations != nil {
				candidateCtx, end = n.startObserved(asking, observe.Op{Name: "keywire.dial", Attrs: []observe.Attr{observe.S("peer", target.String()), observe.MS("route", "forwarded"), observe.MS("transport", "stream"), observe.S("via", via.peer.Key.String())}})
			}
			st, err := n.forwardTo(candidateCtx, via, target)
			if end != nil {
				if err != nil {
					e := n.dialEnd(candidateCtx, err)
					e.Attrs = append(e.Attrs, observe.MS("stage", "transport"))
					end(e)
					end = nil
				}
				observations[i] = forwardObservation{ctx: candidateCtx, end: end}
			}
			answers <- forwardAnswer{via: via, st: st, err: err}
		}()
	}
	var last error
	for remaining := len(vias); remaining > 0; {
		a := <-answers
		remaining--
		if a.err != nil {
			last = a.err
			continue
		}
		candidateCtx := ctx
		observation := forwardObservationFor(vias, observations, a.via)
		if observation != nil {
			candidateCtx = observation.ctx
		}
		c, err := n.dialForwarded(candidateCtx, a.via, a.st, target)
		if observation != nil && observation.end != nil {
			e := n.dialEnd(candidateCtx, err)
			stage := "handshake"
			if err == nil {
				stage = "admission"
			}
			e.Attrs = append(e.Attrs, observe.MS("stage", stage))
			observation.end(e)
		}
		if err != nil {
			last = err
			continue
		}
		if raceState != nil {
			raceState.won.Store(true)
		}
		stopAsking()
		go func() {
			for range remaining {
				if late := <-answers; late.st != nil {
					late.st.Reset(CodeCancel)
					if observation := forwardObservationFor(vias, observations, late.via); observation != nil && observation.end != nil {
						e := n.endObserved(observation.ctx, context.Canceled)
						e.Attrs = append(e.Attrs, observe.MS("stage", "transport"))
						observation.end(e)
					}
				}
			}
		}()
		return c, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("%w: %s: %w", ErrUnreachable, target, last)
}
