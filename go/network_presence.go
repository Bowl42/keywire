package keywire

import (
	"bytes"
	"context"
	"slices"
	"time"
)

// Connected reports whether a live connection to key exists in this
// Network. One being revoked, as the roster stopped admitting key, is not:
// it is gone once Roster.Grant or Roster.Apply took the change, though it
// closes only after a last roster sync.
func (n *Network) Connected(key Key) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	for c := range n.conns {
		if c.peer.Key != key || c.revoking.Load() {
			continue
		}
		select {
		case <-c.Done():
		default:
			return true
		}
	}
	return false
}

// Path describes how a live connection reaches a peer.
type Path struct {
	// Kind is "direct", "forwarded" or "relayed", or empty when offline.
	Kind string
	// Via is the relay's URL or the forwarding Node's key in hex, empty for
	// a direct path.
	Via string
	// RTT is the connection's smoothed round trip, zero until measured.
	RTT time.Duration
}

// Path is how new streams to key go now. It is for display: OpenStream
// chooses the path itself.
func (n *Network) Path(key Key) Path {
	return pathOf(n.primary(key))
}

func pathOf(c *Conn) Path {
	if c == nil {
		return Path{}
	}
	p := Path{Kind: "direct", RTT: c.RTT()}
	switch {
	case c.Peer().Relayed:
		p.Kind, p.Via = "relayed", c.via
	case c.Peer().Forwarded:
		p.Kind, p.Via = "forwarded", c.via
	}
	return p
}

// PeerState is a device connected to this one, and how new streams to it
// go.
type PeerState struct {
	// Peer is the device.
	Peer Peer
	// Path is how new streams to it go.
	Path Path
	// Since is when the connection new streams take was made: it changes
	// when the device connects again or moves to a better path.
	Since time.Time
}

// Peers returns the devices connected now, ordered by key. Guests are not
// among them.
func (n *Network) Peers() []PeerState {
	n.mu.Lock()
	seen := map[Key]bool{}
	var conns []*Conn
	for c := range n.conns {
		key := c.peer.Key
		if seen[key] || !n.peerConnLocked(c) {
			continue
		}
		seen[key] = true
		if p := n.primaryLocked(key); p != nil {
			conns = append(conns, p)
		}
	}
	n.mu.Unlock()
	states := make([]PeerState, 0, len(conns))
	for _, c := range conns {
		states = append(states, PeerState{Peer: c.Peer(), Path: pathOf(c), Since: c.since})
	}
	slices.SortFunc(states, func(a, b PeerState) int { return bytes.Compare(a.Peer.Key[:], b.Peer.Key[:]) })
	return states
}

// Watch calls f with Peers now and again after each change, until ctx
// ends or the Network closes. Changes that come while f runs are folded
// into one call with the latest state, so a slow f falls behind by at
// most one.
func (n *Network) Watch(ctx context.Context, f func([]PeerState)) {
	changed := make(chan struct{}, 1)
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	n.watchers[changed] = struct{}{}
	n.mu.Unlock()
	defer func() {
		n.mu.Lock()
		delete(n.watchers, changed)
		n.mu.Unlock()
	}()
	for {
		f(n.Peers())
		select {
		case <-changed:
		case <-ctx.Done():
			return
		case <-n.done:
			return
		}
	}
}

// peersMoved tells the watchers that Peers may have changed.
func (n *Network) peersMoved() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.cfg.Observer != nil {
		n.pathsObservedLocked()
	}
	for w := range n.watchers {
		select {
		case w <- struct{}{}:
		default:
		}
	}
}
