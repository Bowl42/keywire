package keywire

import "time"

const (
	rosterSyncDebounce = 500 * time.Millisecond
	rosterSyncInterval = 10 * time.Minute
)

// syncConnection syncs c's roster as it starts, if dialer, as the roster
// changes, and between owners every interval.
func (n *Network) syncConnection(c *Conn, dialer bool, interval time.Duration) {
	c.sync.runner.start(func() { c.sync.initiate(c) }, func() bool { return n.ownersBoth(c) }, interval, dialer)
	c.sess.AfterClose(c.sync.runner.stop)
}

// ownersBoth reports whether this device and c's peer are both owners.
func (n *Network) ownersBoth(c *Conn) bool {
	local, _, _ := n.cfg.Roster.Admit(n.cfg.Keypair.Public)
	remote, _, _ := n.cfg.Roster.Admit(c.Peer().Key)
	return local == RoleOwner && remote == RoleOwner
}

func (n *Network) syncChanges() {
	var timer *time.Timer
	var due <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		select {
		case <-n.done:
			return
		case <-n.syncChanged:
			if timer == nil {
				timer = time.NewTimer(n.syncDebounce)
			} else {
				timer.Reset(n.syncDebounce)
			}
			due = timer.C
		case <-due:
			due = nil
			n.mu.Lock()
			for c := range n.conns {
				if c.sync != nil {
					c.sync.runner.ask()
				}
			}
			n.mu.Unlock()
		}
	}
}
