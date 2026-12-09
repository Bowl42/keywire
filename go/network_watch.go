package keywire

import "time"

// Paths between Nodes are watched closely so that one which goes silent is
// left for another within seconds rather than when its session times out.
const (
	nodeKeepAlive = 2 * time.Second
	suspectAfter  = 6 * time.Second
)

func keepAliveFor(peer Peer, keepAlive time.Duration) time.Duration {
	if peer.Role == RoleOwner {
		return min(keepAlive, nodeKeepAlive)
	}
	return keepAlive
}

// silent reports a path to another Node that has heard nothing for
// suspectAfter, and a path to any device silent past its IdleTimeout and
// kept open only by the streams it carries (KeptIdleTimeout). It is not
// used while silent; once a new path is made, the probe of older ones
// closes it if it is really gone and carries nothing that matters.
func silent(c *Conn) bool {
	return c.Peer().Role == RoleOwner && c.sess.Silence() > suspectAfter || c.sess.Overdue()
}

// watchPaths has the peer loop dial again as soon as a path goes silent,
// and new streams take another path.
func (n *Network) watchPaths() {
	tick := time.NewTicker(nodeKeepAlive)
	defer tick.Stop()
	for {
		select {
		case <-n.done:
			return
		case <-tick.C:
		}
		n.mu.Lock()
		var changed []Key
		moved := false
		for c := range n.conns {
			if s := silent(c); c.suspect.Swap(s) != s {
				// Either way, new streams may take another path.
				moved = true
				if s {
					changed = append(changed, c.Peer().Key)
				}
			}
		}
		n.mu.Unlock()
		for _, key := range changed {
			n.peersChanged(key, false)
		}
		if moved {
			n.peersMoved()
		}
	}
}
