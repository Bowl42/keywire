package keywire

import (
	"time"

	"github.com/openvandra/keywire/go/internal/wirepb"
)

// relayPairer admits a device outside the Network only to pair with the one
// Node it names, until expires.
func relayPairer(hello *wirepb.RelayHello, key Key, expires time.Time) (Peer, error) {
	if len(hello.PairNode) != len(NodeID{}) || len(hello.Records) != 0 || hello.Guest != nil || hello.Invite != nil || len(hello.InviteSignature) != 0 {
		return Peer{}, errHandshake
	}
	return Peer{Key: key, Role: RoleGuest, Guest: &GuestPeer{Anonymous: true, Expires: expires, node: NodeID(hello.PairNode), pairing: true, knock: hello.Knock}}, nil
}

// admitPairerLocked tells whether the Relay takes one more device to pair
// with node, which must be registered. r.mu is held.
func (r *Relay) admitPairerLocked(network NetworkID, node NodeID, now time.Time) bool {
	target := r.nodes[relayNode{network, node}]
	if target == nil {
		return false
	}
	total, perNode := 0, 0
	for session := range r.sessions {
		if g := session.conn.Peer().Guest; g != nil && g.pairing {
			total++
			if session.network == network && g.node == node {
				perNode++
			}
		}
	}
	if total >= r.cfg.PairSessions || perNode >= r.cfg.PairSessionsPerNode {
		return false
	}
	if now.Sub(target.pairsSince) >= time.Minute {
		target.pairsSince, target.pairs = now, 0
	}
	if target.pairs >= r.cfg.PairsPerNodeMinute {
		return false
	}
	target.pairs++
	return true
}
