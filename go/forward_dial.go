package keywire

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"

	"github.com/Bowl42/keywire/go/internal/mux"
	"github.com/Bowl42/keywire/go/internal/peers"
)

// dialVia connects to the device with key target through via, a
// connection to a forwarding Node or a relay session, end to end with
// target.
func (n *Network) dialVia(ctx context.Context, via *Conn, target Key) (*Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, n.cfg.Limits.HandshakeTimeout)
	defer cancel()
	st, err := n.forwardTo(ctx, via, target)
	if err != nil {
		return nil, err
	}
	return n.dialForwarded(ctx, via, st, target)
}

// forwardTo asks via to forward a stream to target, and returns the stream
// once via has answered OK. A Node is asked for target's key; a relay,
// which knows only the Nodes registered at it, for the id this device's
// roster has for the Node target.
func (n *Network) forwardTo(ctx context.Context, via *Conn, target Key) (*mux.Stream, error) {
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
	c := newConn(path, hs, peer, true, n.cfg.Limits, n.cfg.Roster, n.setupConn)
	if via.relay {
		c.via = via.via
	} else {
		key := via.Peer().Key
		c.via = hex.EncodeToString(key[:])
	}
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
	type answer struct {
		via *Conn
		st  *mux.Stream
		err error
	}
	answers := make(chan answer, len(vias))
	asking, stopAsking := context.WithCancel(ctx)
	defer stopAsking()
	for _, via := range vias {
		go func() {
			st, err := n.forwardTo(asking, via, target)
			answers <- answer{via, st, err}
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
		c, err := n.dialForwarded(ctx, a.via, a.st, target)
		if err != nil {
			last = err
			continue
		}
		stopAsking()
		go func() {
			for range remaining {
				if late := <-answers; late.st != nil {
					late.st.Reset(CodeCancel)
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
