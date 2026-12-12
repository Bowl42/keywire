package keywire

import (
	"context"
	"github.com/Bowl42/keywire/go/dialpolicy"
	"github.com/Bowl42/keywire/go/internal/mux"
	"io"
	"time"
)

// The pinned carrier authenticates both endpoints. Only the negotiated
// generation can bind a destination to this corridor.
func (r *Relay) registerTransit(s *relaySession) func(*mux.Stream) {
	return func(st *mux.Stream) {
		r.mu.Lock()
		if r.closed || r.transit.draining || s.registering {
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
			if _, err := st.Write([]byte{1}); err != nil {
				st.Reset(CodeCancel)
				return
			}
			var ready [1]byte
			if _, err := io.ReadFull(st, ready[:]); err != nil || ready[0] != 1 {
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
func (n *Network) registerTransitTarget(c *Conn) {
	route := n.cfg.Transit
	if route == nil || !n.isOwner() || route.Network != n.cfg.Network || c.via != route.Last.URL || c.peer.Key != route.Last.Noise {
		return
	}

	go func() {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			select {
			case <-c.Done():
				cancel()
			case <-ctx.Done():
			}
		}()
		delay := 15 * time.Second
		for !n.registerCircuit(ctx, c, *route) {
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			delay = min(5*time.Minute, 2*delay)
		}
	}()
}
func (n *Network) registerCircuit(parent context.Context, c *Conn, route Corridor) bool {
	ctx, cancel := context.WithTimeout(dialpolicy.WithPolicy(parent, n.cfg.DialPolicy), serviceTimeout)
	defer cancel()
	if route.check(ctx, true) != nil {
		return false
	}
	st, err := c.openServiceStream(ctx, transitRegistration)
	if err != nil {
		return false
	}
	stop := context.AfterFunc(ctx, func() { st.Reset(CodeCancel) })
	defer stop()
	defer func() { _ = st.Close() }()

	id := route.ID()
	if _, err = st.Write(id[:]); err != nil {
		return false
	}
	var ack [1]byte
	if _, err = io.ReadFull(st, ack[:]); err != nil || ack[0] != 1 {
		st.Reset(CodeCancel)
		return false
	}
	c.deliveryOnce.Do(func() {
		c.registerService(transitDelivery, n.relayIncoming(c, make(chan struct{}, forwardedPerConn), relayTransit))
	})
	if _, err = st.Write([]byte{1}); err != nil {
		return false
	}
	_, err = io.ReadFull(st, ack[:])
	return err == nil && ack[0] == 1
}
