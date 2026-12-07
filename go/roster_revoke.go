package keywire

import (
	"context"
	"time"
)

const rosterRevokeTimeout = 2 * time.Second

// revoke ends c, whose peer the roster no longer admits. What it carries
// fails before it returns, in the goroutine that changed the roster: every
// stream, those queued for AcceptStream and both legs of what this Node
// forwards for it, even one being set up, with code 1; new streams but roster sync are
// refused; and c counts as gone for Connected, Peers and new streams, its
// watchers told. Only then, in the background, does a last roster sync
// tell the peer, before c closes within rosterRevokeTimeout.
//
// Every call returns only once that is done, whichever call began it: a
// readmit that loses the race to another, such as the periodic check's or
// a registration's, still returns after the streams failed. The work never
// waits on the peer, and takes no lock a caller of revoke may hold: the
// connection's session, linkMu, the inbox's and the Network's, each
// briefly. revoke is not called with any of them held.
func (c *Conn) revoke() {
	if c.observer != nil {
		c.terminalObserved("revoked")
	}
	done := c.revokedChan()
	if !c.revoking.CompareAndSwap(false, true) {
		<-done
		return
	}
	if c.revokeGate != nil {
		c.revokeGate()
	}
	// An extension call that found c admitted has started by now; none
	// starts later.
	c.extensionStart.Lock()
	c.extensionStart.Unlock() //nolint:staticcheck // An empty critical section: a barrier.
	c.sess.RestrictToRoster()
	c.runRevokeHooks()
	if n := c.net; n != nil {
		n.inbox.drop(c)
		n.peersMoved()
	}
	close(done)
	if c.sync == nil {
		_ = c.Close()
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), rosterRevokeTimeout)
		defer cancel()
		stop := context.AfterFunc(ctx, func() { _ = c.Close() })
		defer stop()
		defer func() { _ = c.Close() }()
		select {
		case c.sync.slots <- struct{}{}:
			defer func() { <-c.sync.slots }()
		case <-ctx.Done():
			return
		case <-c.Done():
			return
		}
		st, err := c.openServiceStream(ctx, 1)
		if err == nil {
			c.sync.runContext(ctx, st, true)
		}
	}()
}

// revokedChan is c.revoked, made as first needed.
func (c *Conn) revokedChan() chan struct{} {
	c.linkMu.Lock()
	defer c.linkMu.Unlock()
	if c.revoked == nil {
		c.revoked = make(chan struct{})
	}
	return c.revoked
}

// revokeHook is work revoke does for c before it returns (onRevoke).
type revokeHook struct{ f func() }

// onRevoke has revoke run f before it returns, as for the legs of a
// forward through this Node, which a revocation of either end fails; f
// must not wait on a peer. It reports false, registering nothing, if c is
// already being revoked; unlink drops f. A connection registers at most
// forwardsPerConn as a forward's requester and forwardsPerNode as its
// carrier.
func (c *Conn) onRevoke(f func()) (unlink func(), ok bool) {
	c.linkMu.Lock()
	defer c.linkMu.Unlock()
	if c.revoking.Load() {
		return nil, false
	}
	h := &revokeHook{f}
	if c.linked == nil {
		c.linked = map[*revokeHook]struct{}{}
	}
	c.linked[h] = struct{}{}
	return func() {
		c.linkMu.Lock()
		delete(c.linked, h)
		c.linkMu.Unlock()
	}, true
}

// runRevokeHooks runs what onRevoke registered; revoking is set first, so
// that nothing registers after.
func (c *Conn) runRevokeHooks() {
	c.linkMu.Lock()
	linked := c.linked
	c.linked = nil
	c.linkMu.Unlock()
	for h := range linked {
		h.f()
	}
}
