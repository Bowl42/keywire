package keywire

import (
	"context"
	"slices"
	"time"
)

// OpenExistingExtensionStream never starts a connection attempt, even
// if the selected connection disappears while opening the stream.
func (n *Network) OpenExistingExtensionStream(ctx context.Context, key Key, service byte, opts ...StreamOption) (*Stream, error) {
	if service < FirstExtensionService || n.extension(service) == nil {
		return nil, ErrNotExtension
	}
	c := n.primary(key)
	if c == nil {
		return nil, ErrUnreachable
	}
	return c.openExtensionStream(ctx, service, opts...)
}

// managed checks live local ownership. Call it outside n.mu because
// roster admission takes its own lock and calls the configured clock.
func (n *Network) managed(c *Conn) bool {
	return n.negotiatedManaged(c) && n.isOwner()
}

// negotiatedManaged uses only local configuration and the authenticated
// handshake. Callers granting access check ownership before taking n.mu.
func (n *Network) negotiatedManaged(c *Conn) bool {
	const need = featureManaged | featureAlternates
	return c != nil && n.cfg.PathRTT.Managed && !n.cfg.PathRTT.Disabled && c.peer.Role == RoleOwner && c.features&need == need
}

func (p *pathPeer) clearChoice() {
	p.chosen, p.rival, p.lease, p.guardUntil = nil, nil, time.Time{}, time.Time{}
	// A lookup or retirement can notice the change before the next tick.
	p.choiceChanged = true
}

func (n *Network) relayPreempted(p *pathPeer, best *Conn) bool {
	return p.chosen != nil && p.chosen.peer.Relayed && best != nil && !best.peer.Relayed &&
		(!p.lease.IsZero() || !p.guardUntil.IsZero() || n.negotiatedManaged(p.chosen))
}

func (p *pathPeer) expire(now time.Time) {
	if !p.lease.IsZero() && !now.Before(p.lease) {
		p.clearChoice()
	}
}

// RelayCandidate identifies one authenticated connection, not just a URL.
// Samples is monotonic for its lifetime. A zero RTT is unknown.
type RelayCandidate struct {
	ID                     uint64
	Via, Second            string
	Current                bool
	RTT                    time.Duration
	Samples                uint64
	Missed, Received, Sent uint64
}

// RelayCandidates returns only live negotiated relay paths for the current
// owner. A direct or Node-forwarded primary is left to the native scheduler.
func (n *Network) RelayCandidates(key Key) []RelayCandidate {
	if !n.isOwner() {
		return nil
	}
	if _, ok := n.cfg.Roster.NodeOf(key); !ok {
		return nil
	}
	sites := n.relayURLs()
	n.mu.Lock()
	defer n.mu.Unlock()
	cur := n.primaryLocked(key)
	if !n.negotiatedManaged(cur) || !cur.peer.Relayed {
		return nil
	}
	var out []RelayCandidate
	for c := range n.conns {
		if c.peer.Key != key || !c.peer.Relayed || !n.negotiatedManaged(c) || !n.usableLocked(c) || c.second != "" && !c.dialer || !slices.Contains(sites, c.via) {
			continue
		}
		rtt, count := c.sess.RTTSample()
		missed, rx, tx := c.sess.PathCounters()
		out = append(out, RelayCandidate{c.id, c.via, c.second, c == cur, rtt, count, missed, rx, tx})
	}
	return out
}

// PreferRelay atomically replaces the expected current generation for
// new streams only. Expiration restores the normal path scheduler.
func (n *Network) PreferRelay(key Key, current, next uint64, until time.Time) bool {
	if !n.isOwner() {
		return false
	}
	node, ok := n.cfg.Roster.NodeOf(key)
	if !ok {
		return false
	}
	sites := n.relayURLs()
	n.mu.Lock()
	cur := n.primaryLocked(key)
	for c := range n.conns {
		if c.peer.Key == key && !c.peer.Relayed && n.usableLocked(c) {
			n.mu.Unlock()
			return false
		}
	}
	now := time.Now()
	p := n.paths[key]
	if p != nil && now.Sub(p.used) < inUseFor && n.negotiatedManaged(cur) && cur.id == current && cur.peer.Relayed && until.After(now) && until.Sub(now) <= time.Minute {
		for c := range n.conns {
			if c.id == next && c.peer.Key == key && c.peer.Node == node && n.negotiatedManaged(c) && c.peer.Relayed && n.usableLocked(c) && (c.second == "" || c.dialer) && slices.Contains(sites, c.via) {
				p.chosen, p.rival, p.lease = c, nil, until
				c.pathUsed = now
				n.mu.Unlock()
				if c != cur {
					n.peersMoved()
				}
				return true
			}
		}
	}
	n.mu.Unlock()
	return false
}

// ProbeRelay connects to an existing owner through a configured site.
// It shares the scheduler's dial and alternate limits.
func (n *Network) ProbeRelay(ctx context.Context, key Key, site string) error {
	return n.probeSite(ctx, key, site, false)
}
func (n *Network) probeSite(ctx context.Context, key Key, site string, transit bool) error {
	if !n.isOwner() || !slices.Contains(n.relayURLs(), site) {
		return ErrNotAdmitted
	}
	node, ok := n.cfg.Roster.NodeOf(key)
	if !ok {
		return ErrNotAdmitted
	}
	if n.pathDials.Add(1) > maxPathDials {
		n.pathDials.Add(-1)
		return ErrBusy
	}
	defer n.pathDials.Add(-1)
	n.mu.Lock()
	cur := n.primaryLocked(key)
	p := n.paths[key]
	if p != nil && p.testingRelay {
		n.mu.Unlock()
		return ErrBusy
	}
	if !n.negotiatedManaged(cur) || !cur.peer.Relayed || p == nil || time.Since(p.used) >= inUseFor {
		n.mu.Unlock()
		return ErrUnreachable
	}
	// Match the measurement quota: silent paths still occupy capacity,
	// but only usable paths can be the anchor or satisfy this probe.
	var anchor *Conn
	count := 0
	for c := range n.conns {
		if c.peer.Key != key || !n.peerConnLocked(c) || c.sess.GoingAway() {
			continue
		}
		if c.dialer && n.alternateFor(c, false, true) {
			count++
		}
		// Count the slot until GOAWAY, but never offer a queued release.
		if c.idleRetiring || silent(c) {
			continue
		}
		if c.via == site && c.peer.Relayed && n.negotiatedManaged(c) && (c.second != "") == transit && (!transit || c.dialer) {
			n.mu.Unlock()
			return nil
		}
		if anchor == nil || outranks(c, anchor) {
			anchor = c
		}
	}
	if anchor != nil && anchor.dialer && n.alternateFor(anchor, false, true) {
		count--
	}
	if count >= n.cfg.PathRTT.Alternates {
		n.mu.Unlock()
		return ErrBusy
	}
	p.testingRelay = true
	n.mu.Unlock()
	defer func() { n.mu.Lock(); p.testingRelay = false; n.mu.Unlock() }()
	if transit {
		return n.dialTransit(ctx, node, key)
	}
	c, err := n.dialRelayed(ctx, site, node)
	if err != nil {
		return err
	}
	if !n.managed(c) || c.peer.Key != key {
		c.sess.GoAway()
		return ErrUnreachable
	}
	return nil
}
