package keywire

import (
	"context"
	"time"

	"github.com/Bowl42/keywire/go/internal/mux"
)

const rosterRevokeTimeout = 2 * time.Second

// revoke ends c, whose peer the roster no longer admits. What it carries
// fails before it returns, in the goroutine that changed the roster: every
// stream, those queued for AcceptStream and the other legs of what this
// Node forwards for it, with code 1; new streams but roster sync are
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
	done := c.revokedChan()
	if !c.revoking.CompareAndSwap(false, true) {
		<-done
		return
	}
	if c.revokeGate != nil {
		c.revokeGate()
	}
	c.sess.RestrictToRoster()
	c.resetLinked()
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

// link has revoke reset st, a stream of another connection that carries
// what c does, such as the other leg of a forward through this Node; if c
// is already revoked, st is reset at once. The returned func unlinks it.
// A connection links at most forwardsPerConn streams as a forward's
// requester and forwardsPerNode as its carrier.
func (c *Conn) link(st *mux.Stream) (unlink func()) {
	c.linkMu.Lock()
	if c.revoking.Load() {
		c.linkMu.Unlock()
		st.Reset(mux.CodeRefused)
		return func() {}
	}
	if c.linked == nil {
		c.linked = map[*mux.Stream]struct{}{}
	}
	c.linked[st] = struct{}{}
	c.linkMu.Unlock()
	return func() {
		c.linkMu.Lock()
		delete(c.linked, st)
		c.linkMu.Unlock()
	}
}

// resetLinked resets the streams linked to c; revoking is set first, so
// that none is linked after.
func (c *Conn) resetLinked() {
	c.linkMu.Lock()
	linked := c.linked
	c.linked = nil
	c.linkMu.Unlock()
	for st := range linked {
		st.Reset(mux.CodeRefused)
	}
}
