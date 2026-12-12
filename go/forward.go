package keywire

import (
	"sync/atomic"

	"github.com/Bowl42/keywire/go/internal/mux"
	"github.com/Bowl42/keywire/go/internal/wirepb"
)

const (
	forwardsPerConn  = 8
	forwardsPerNode  = 64
	forwardedPerConn = 32
)

type forwarding struct {
	active atomic.Int32
	// observe is a test hook, set before tracking any connections.
	observe func([]byte)
	// opened, a test hook too, is told of a forward's two legs once the
	// second is open, before the requester is answered.
	opened func(requester, carrier *mux.Stream)
}

// nodeForwarded reports whether a Node carries the connection to p. Such
// a connection neither asks for forwards nor carries them: forwarding is
// one hop. One a single relay carries may do both, so that a device that reaches
// no Node directly reaches the others, and is reached, through the one it
// relays to.
func nodeForwarded(p Peer) bool { return p.Forwarded && !p.Relayed }

func (n *Network) registerForwarding(c *Conn) {
	// A two-site circuit terminates here. Neither end serves another hop.
	if c.second != "" {
		return
	}
	forwards := make(chan struct{}, forwardsPerConn)
	forwarded := make(chan struct{}, forwardedPerConn)
	c.registerService(2, func(st *mux.Stream) {
		// Only Nodes forward.
		if _, _, ok := n.cfg.Roster.Admit(c.Peer().Key); !ok || nodeForwarded(c.Peer()) || !n.isOwner() {
			n.replyForward(c, st, Key{}, wirepb.ForwardStatus_FORWARD_STATUS_REFUSED)
			return
		}
		select {
		case forwards <- struct{}{}:
		default:
			if n.cfg.Observer != nil {
				n.limitObserved("forward_conn", c.peer.Key)
			}
			n.replyForward(c, st, Key{}, wirepb.ForwardStatus_FORWARD_STATUS_BUSY)
			return
		}
		if n.forward.active.Add(1) > forwardsPerNode {
			if n.cfg.Observer != nil {
				n.limitObserved("forward_node", c.peer.Key)
			}
			n.forward.active.Add(-1)
			<-forwards
			n.replyForward(c, st, Key{}, wirepb.ForwardStatus_FORWARD_STATUS_BUSY)
			return
		}
		go n.serveForwardSlot(c, st, forwards)
	})
	c.registerService(3, func(st *mux.Stream) {
		role, _, admitted := n.cfg.Roster.Admit(c.Peer().Key)
		if !admitted || role != RoleOwner || nodeForwarded(c.Peer()) {
			st.Reset(CodeCancel)
			return
		}
		select {
		case forwarded <- struct{}{}:
		default:
			if n.cfg.Observer != nil {
				n.limitObserved("forward_conn", c.peer.Key)
			}
			st.Reset(CodeCancel)
			return
		}
		select {
		case n.pending <- struct{}{}:
		default:
			if n.cfg.Observer != nil {
				n.limitObserved("PendingHandshakes", c.peer.Key)
			}
			<-forwarded
			st.Reset(CodeCancel)
			return
		}
		go func() {
			defer func() { <-forwarded }()
			n.acceptForward(c, st, false)
		}()
	})
}
