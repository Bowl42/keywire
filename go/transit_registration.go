package keywire

import (
	"context"
	"github.com/Bowl42/keywire/go/internal/mux"
	"io"
	"time"
)

// The pinned carrier authenticates both endpoints. Only the negotiated
// generation can bind a destination to this corridor.
func (r *Relay) registerTransit(s *relaySession) func(*mux.Stream) {
	return func(st *mux.Stream) {
		r.mu.Lock()
		if r.closed || s.registering || s.transit {
			r.mu.Unlock()
			st.Reset(CodeCancel)
			return
		}
		s.registering = true
		r.workers.Add(1)
		r.mu.Unlock()
		go func() {
			defer r.workers.Done()
			defer func() { r.mu.Lock(); s.registering = false; r.mu.Unlock() }()
			timer := time.AfterFunc(serviceTimeout, func() { st.Reset(CodeCancel) })
			defer timer.Stop()
			var id [32]byte
			if _, err := io.ReadFull(st, id[:]); err != nil || id != r.cfg.Transit.Route.ID() {
				st.Reset(CodeCancel)
				return
			}
			r.mu.Lock()
			s.transit = true
			r.mu.Unlock()
			_, _ = st.Write([]byte{1})
			_ = st.Close()
		}()
	}
}
func (n *Network) registerTransitTarget(parent context.Context, c *Conn) {
	route := n.cfg.Transit
	if route == nil || !n.isOwner() || route.Network != n.cfg.Network || c.via != route.Last.URL || c.peer.Key != route.Last.Noise {
		return
	}
	ctx, cancel := context.WithTimeout(parent, serviceTimeout)
	defer cancel()
	if route.check(ctx, true) != nil {
		return
	}
	st, err := c.openServiceStream(ctx, transitRegistration)
	if err != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { st.Reset(CodeCancel) })
	defer stop()
	defer func() { _ = st.Close() }()
	c.registerService(transitDelivery, n.relayIncoming(c, make(chan struct{}, forwardedPerConn), relayTransit))
	id := route.ID()
	if _, err = st.Write(id[:]); err != nil {
		return
	}
	var ack [1]byte
	if _, err = io.ReadFull(st, ack[:]); err != nil || ack[0] != 1 {
		st.Reset(CodeCancel)
	}
}
