package keywire

import (
	"context"
	"io"

	"github.com/openvandra/keywire/go/internal/mux"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

func (r *Relay) forwardService(s *relaySession) func(*mux.Stream) {
	return func(st *mux.Stream) {
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			st.Reset(CodeCancel)
			return
		}
		limit := r.cfg.ForwardsPerSession
		if g := s.conn.Peer().Guest; g != nil && g.pairing {
			limit = 1
		}
		if s.forwards >= limit {
			r.mu.Unlock()
			r.log("forward limit", s.network)
			st.ReplyAndClose(byte(wirepb.ForwardStatus_FORWARD_STATUS_BUSY))
			return
		}
		r.workers.Add(1)
		s.forwards++
		r.mu.Unlock()
		go func() {
			defer r.workers.Done()
			defer func() { r.mu.Lock(); s.forwards--; r.mu.Unlock() }()
			r.forward(s, st)
		}()
	}
}

func (r *Relay) forward(s *relaySession, st *mux.Stream) {
	ctx, cancel := context.WithTimeout(context.Background(), serviceTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { st.Reset(CodeCancel) })
	defer stop()
	var node NodeID
	if _, err := io.ReadFull(st, node[:]); err != nil {
		st.Reset(CodeCancel)
		return
	}
	guest := s.conn.Peer().Guest
	if guest != nil && node != guest.node {
		stop()
		st.ReplyAndClose(byte(wirepb.ForwardStatus_FORWARD_STATUS_REFUSED))
		return
	}
	r.mu.Lock()
	target := r.nodes[relayNode{s.network, node}]
	status := wirepb.ForwardStatus_FORWARD_STATUS_OK
	if target == nil {
		status = wirepb.ForwardStatus_FORWARD_STATUS_UNREACHABLE
	} else if target.incoming >= r.cfg.ForwardsPerNode {
		status = wirepb.ForwardStatus_FORWARD_STATUS_BUSY
	} else {
		target.incoming++
	}
	r.mu.Unlock()
	if status != wirepb.ForwardStatus_FORWARD_STATUS_OK {
		stop()
		st.ReplyAndClose(byte(status))
		return
	}
	defer func() { r.mu.Lock(); target.incoming--; r.mu.Unlock() }()
	service := byte(3)
	if guest != nil && guest.knock {
		service = 5
	} else if guest != nil && guest.pairing {
		service = 4
	}
	path, err := target.conn.openServiceStream(ctx, service)
	if err != nil {
		stop()
		st.ReplyAndClose(byte(wirepb.ForwardStatus_FORWARD_STATUS_UNREACHABLE))
		return
	}
	defer path.Reset(CodeCancel)
	// Both legs carry a whole connection between two devices: neither
	// session ends for silence before KeptIdleTimeout while they do.
	st.Keep()
	path.Keep()
	if _, err := st.Write([]byte{byte(status)}); err != nil {
		st.Reset(CodeCancel)
		return
	}
	if !stop() || ctx.Err() != nil {
		st.Reset(CodeCancel)
		return
	}
	// Why a forward ended explains a connection through the relay cut at
	// both ends: "carrier" is the target's session ending, "requester"
	// the requester's, "leg" either end resetting its leg.
	ended := pipeForward(s.conn, target.conn, st, path, r.done, r.observe)
	r.log("forward ended: "+ended, s.network)
}
