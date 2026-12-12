package keywire

import (
	"testing"
	"testing/synctest"
	"time"
)

// Seed the scheduler state after an accepted lease without live relay I/O.
func seedRelayLease(n *Network, key Key, c *Conn, until time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	p := n.paths[key]
	p.chosen, p.rival, p.lease = c, nil, until
}

func TestManagedExpiryNotification(t *testing.T) {
	for _, first := range []string{"measurement", "lookup"} {
		t.Run(first, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n, key := managedTarget(t)
				a := trackManaged(t, n, key, 1, "wss://a.invalid/", time.Millisecond)
				b := trackManaged(t, n, key, 2, "wss://b.invalid/", time.Millisecond)
				settleLatency(time.Millisecond)
				seedRelayLease(n, key, a, time.Now().Add(time.Second))
				// Observe notifications without a Watch callback doing its own lookup.
				changed := make(chan struct{}, 1)
				n.mu.Lock()
				n.watchers[changed] = struct{}{}
				n.mu.Unlock()
				time.Sleep(time.Second)
				synctest.Wait()
				if first == "lookup" && n.primary(key) != b {
					t.Fatal("lookup kept expired lease")
				}
				n.measurePathsOnce(time.Now())
				select {
				case <-changed:
				default:
					t.Error("no expiry notification")
				}
				n.mu.Lock()
				guard := n.paths[key].guardUntil
				n.mu.Unlock()
				if !guard.IsZero() {
					t.Error("guard survived expiry")
				}
				if n.primary(key) != b {
					t.Fatal("wrong fallback")
				}
				n.measurePathsOnce(time.Now())
				select {
				case <-changed:
					t.Error("duplicate expiry notification")
				default:
				}
			})
		})
	}
}

func TestManagedSilentDirectRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, key := managedTarget(t)
		a := trackManaged(t, n, key, 1, "wss://a.invalid/", time.Millisecond)
		b := trackManaged(t, n, key, 2, "wss://b.invalid/", time.Millisecond)
		direct, remote := latencyConn(t, n, n.cfg.Roster.peer(key), time.Millisecond, "")
		n.track(direct, false)
		settleLatency(time.Millisecond)
		if n.primary(key) != direct {
			t.Fatal("direct not selected")
		}
		silence := func() {
			remote.drop.Store(true)
			time.Sleep(suspectAfter + nodeKeepAlive)
			synctest.Wait()
			if !silent(direct) || direct.Err() != nil {
				t.Fatal("expected a silent live connection")
			}
		}
		silence()
		seedRelayLease(n, key, a, time.Now().Add(30*time.Second))
		remote.drop.Store(false)
		time.Sleep(2 * nodeKeepAlive)
		synctest.Wait()
		if silent(direct) {
			t.Fatal("direct did not recover")
		}
		// No primary lookup while the direct path is healthy.
		n.measurePathsOnce(time.Now())
		n.mu.Lock()
		p := n.paths[key]
		stale := p.chosen != nil || !p.lease.IsZero() || !p.guardUntil.IsZero()
		n.mu.Unlock()
		if stale {
			t.Error("measurement kept relay choice after direct recovery")
		}
		silence()
		if n.primary(key) != b {
			t.Fatal("old lease revived on second silence")
		}
	})
}
