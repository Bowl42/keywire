package keywire

import (
	"time"

	"github.com/Bowl42/keywire/go/internal/mux"
	"github.com/Bowl42/keywire/go/internal/noise"
)

func (n *Network) acceptedConn(path msgPath, hs *noise.Handshake, peer Peer, origin ...func(*Conn, *mux.Config)) *Conn {
	c := newConn(path, hs, peer, false, n.cfg.Limits, n.cfg.Roster, append(origin, n.setupConn, func(c *Conn, cfg *mux.Config) {
		if peer.Role != RoleGuest {
			return
		}
		if peer.Guest.shared && !peer.Guest.Anonymous && peer.Guest.roster != nil {
			cfg.Services[serviceRevocations] = n.revocationService(c)
		}
		cfg.RefuseApplication = !peer.Guest.shared
		if cfg.RefuseApplication {
			cfg.Services[4] = func(st *mux.Stream) {
				if c.inviteAttempt.Swap(true) {
					st.Reset(CodeCancel)
					return
				}
				go func() {
					select {
					case <-c.tracked:
						n.serveInvite(c, st)
					case <-c.Done():
						st.Reset(CodeCancel)
					}
				}()
			}
		}
	})...)
	// The guest roster its handshake held is the connection's until it
	// closes.
	if peer.Guest != nil && peer.Guest.roster != nil {
		e := peer.Guest.roster
		c.sess.AfterClose(func() { n.cfg.guestRosters.release(e) })
	}
	return c
}

func (n *Network) guestSlotLocked(c *Conn) bool {
	if c.peer.Role != RoleGuest {
		return true
	}
	total, network := 0, 0
	for live := range n.conns {
		if live.peer.Role != RoleGuest {
			continue
		}
		select {
		case <-live.Done():
			continue
		default:
		}
		total++
		if sameGuest(live.peer, c.peer) {
			network++
		}
	}
	if n.cfg.Observer != nil {
		if total >= n.cfg.Limits.GuestConns {
			n.limitObserved("GuestConns", c.peer.Key)
		} else if network >= n.cfg.Limits.GuestConnsPerNetwork {
			n.limitObserved("GuestConnsPerNetwork", c.peer.Key)
		}
	}
	return total < n.cfg.Limits.GuestConns && network < n.cfg.Limits.GuestConnsPerNetwork
}

// sameGuest reports whether a and b count as one guest against
// GuestConnsPerNetwork: the same grantee, or both anonymous guests come only
// to redeem an invite, whose keys cost nothing to make.
func sameGuest(a, b Peer) bool {
	if a.Guest.Anonymous && b.Guest.Anonymous && a.Guest.Share == ([16]byte{}) && b.Guest.Share == ([16]byte{}) {
		return true
	}
	return a.Grantee() == b.Grantee()
}

func (c *Conn) expireGuest() {
	if c.peer.Guest == nil || c.peer.Guest.Expires.IsZero() {
		return
	}
	timer := time.NewTimer(time.Until(c.peer.Guest.Expires))
	go func() {
		defer timer.Stop()
		select {
		case <-timer.C:
			if c.observer != nil {
				c.terminalObserved("revoked")
			}
			_ = c.Close()
		case <-c.Done():
		}
	}()
}

func (n *Network) guestRevocation() uint64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.guestEpoch
}

// CloseGuests closes the connections of the guests the share let in, and
// has any guest handshake in progress start over, so that one the
// application no longer admits (Guests.Admit) is refused.
func (n *Network) CloseGuests(share [16]byte) {
	n.mu.Lock()
	// One counter bounds revocation history; any overlapping share handshake
	// must redial, even if another share was closed.
	n.guestEpoch++
	var conns []*Conn
	for c := range n.conns {
		if c.peer.Role == RoleGuest && c.peer.Guest.Share == share {
			conns = append(conns, c)
		}
	}
	n.mu.Unlock()
	// Whom the Node admits changed: extensions check their guests again.
	n.raiseFeeds()
	for _, c := range conns {
		if c.observer != nil {
			c.terminalObserved("revoked")
		}
		_ = c.Close()
	}
}
