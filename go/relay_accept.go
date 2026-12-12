package keywire

import (
	"github.com/Bowl42/keywire/go/internal/mux"
	"github.com/Bowl42/keywire/go/internal/wirepb"
)

// What a relay forwards on a service: a member's connection, an invite
// pairing or a knock.
type relayIncomingKind uint8

const (
	relayForwarded relayIncomingKind = iota
	relayPair
	relayKnock
	relayTransit
)

func (n *Network) registerRelayIncoming(c *Conn) {
	slots := make(chan struct{}, forwardedPerConn)
	pairs := make(chan struct{}, n.cfg.Limits.RelayPairings)
	c.registerService(2, func(st *mux.Stream) { n.replyForward(c, st, Key{}, wirepb.ForwardStatus_FORWARD_STATUS_REFUSED) })
	c.registerService(3, n.relayIncoming(c, slots, relayForwarded))
	c.registerService(4, n.relayIncoming(c, pairs, relayPair))
	c.registerService(5, n.relayIncoming(c, pairs, relayKnock))
}

// relayIncoming accepts a connection the relay forwards; on service 4,
// from a device the relay let in only to pair, nothing but an invite
// pairing; on 5, from one it let in to knock, nothing but a knock.
func (n *Network) relayIncoming(c *Conn, slots chan struct{}, kind relayIncomingKind) func(*mux.Stream) {
	return func(st *mux.Stream) {
		if !n.isOwner() || kind == relayPair && !n.relayPairs(patternPair) || kind == relayKnock && !n.relayPairs(patternKnock) {
			st.Reset(CodeCancel)
			return
		}
		select {
		case slots <- struct{}{}:
		default:
			if n.cfg.Observer != nil {
				limit := "forward_conn"
				if kind == relayPair || kind == relayKnock {
					limit = "RelayPairings"
				}
				n.limitObserved(limit, c.peer.Key)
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
			<-slots
			st.Reset(CodeCancel)
			return
		}
		go func() {
			defer func() { <-slots }()
			if kind == relayTransit {
				if _, err := st.Write([]byte{1}); err != nil {
					<-n.pending
					st.Reset(CodeCancel)
					return
				}
			}
			if kind == relayForwarded || kind == relayTransit {
				n.acceptForward(c, st, kind == relayTransit)
			} else {
				n.acceptRelayPairing(c, st, kind == relayKnock)
			}
		}()
	}
}

// RelayPairing is a set of the pairings a Node takes through its relays.
type RelayPairing uint8

const (
	// RelayPairInvite takes devices pairing with an open invite (Invites).
	RelayPairInvite RelayPairing = 1 << iota
	// RelayPairKnock takes knocks.
	RelayPairKnock
)

// relayPairs reports whether this Node takes the pairing pattern through
// a relay: it must take pairings at all, and Config.RelayPairing, invites
// alone if zero, must include it.
func (n *Network) relayPairs(pattern byte) bool {
	allowed := n.cfg.RelayPairing
	if allowed == 0 {
		allowed = RelayPairInvite
	}
	switch pattern {
	case patternPair:
		return n.cfg.Invites != nil && n.cfg.Approve != nil && allowed&RelayPairInvite != 0
	case patternKnock:
		return n.cfg.Approve != nil && allowed&RelayPairKnock != 0
	}
	return false
}
