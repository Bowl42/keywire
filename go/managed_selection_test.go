package keywire

import (
	"testing"
	"testing/synctest"
	"time"
)

// Exercise the tracking boundary shared by local probes and inbound paths.
// No wall-clock measurement tick can intervene between two calls.
func managedTarget(t *testing.T) (*Network, Key) {
	t.Helper()
	d := newForwardDevice(t)
	r := d.net.cfg.Roster
	key := Key{4}
	for i, k := range []Key{d.kp.Public, key} {
		b := byte(i + 4)
		grantTest(t, r, testSigner, Grant{Kind: GrantOwnerAdd, Signing: NewSigner([32]byte{b}).Public(), Noise: k, Node: NodeID{b}, Name: "Owner"})
	}
	n, err := New(Config{App: testApp, Network: testNetwork, Keypair: d.kp, Roster: r, Passive: true, PathRTT: PathRTT{Managed: true}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	n.pathUsed(key)
	return n, key
}

func trackManaged(t *testing.T, n *Network, key Key, id byte, site string, delay time.Duration) *Conn {
	t.Helper()
	peer := n.cfg.Roster.peer(key)
	peer.Forwarded, peer.Relayed = site != "", site != ""
	c, _ := latencyConn(t, n, peer, delay, site)
	c.id, c.hash, c.features = uint64(id), []byte{id}, featureAlternates|featureManaged
	return n.track(c, false)
}

func TestManagedFallbackBeforeMeasurement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, key := managedTarget(t)
		a := trackManaged(t, n, key, 1, "wss://a.invalid/", time.Millisecond)
		b := trackManaged(t, n, key, 2, "wss://b.invalid/", time.Millisecond)
		if n.primary(key) != a {
			t.Fatal("first probe displaced A")
		}
		_ = a.Close()
		if n.primary(key) != b {
			t.Fatal("B did not take over")
		}
		trackManaged(t, n, key, 3, "wss://c.invalid/", time.Millisecond)
		if n.primary(key) != b {
			t.Fatal("C displaced B before measurement")
		}
	})
}

func TestManagedLocalMember(t *testing.T) {
	f := newForwardFixture(t, nil)
	cfg := f.client.net.cfg
	cfg.PathRTT.Managed = true
	n := Network{cfg: cfg}
	c := &Conn{peer: cfg.Roster.peer(f.a.kp.Public), features: featureAlternates | featureManaged}
	c.peer.Relayed = true
	if cfg.features()&featureManaged != 0 {
		t.Error("member advertised managed paths")
	}
	if n.managed(c) || n.alternate(c, false) {
		t.Error("member retained a managed relay")
	}
}

func TestManagedLeaseAcrossIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, key := managedTarget(t)
		a := trackManaged(t, n, key, 1, "wss://a.invalid/", time.Millisecond)
		b := trackManaged(t, n, key, 2, "wss://b.invalid/", time.Millisecond)
		synctest.Wait()
		// Supply the allowlist only during this synchronous renewal, between
		// relay client ticks in the test clock.
		n.cfg.Relays = func() []string { return []string{a.via, b.via} }
		now := time.Now()
		n.mu.Lock()
		p := n.paths[key]
		p.used = now.Add(-299 * time.Second)
		p.guardUntil = time.Time{}
		n.mu.Unlock()
		if !n.PreferRelay(key, a.id, a.id, now.Add(12*time.Second)) {
			t.Fatal("renewal failed")
		}
		n.cfg.Relays = nil
		n.measurePathsOnce(now.Add(2 * time.Second))
		if n.primary(key) != a {
			t.Fatal("idle cutoff truncated the lease")
		}
		n.mu.Lock()
		p.used = now.Add(-inUseFor)
		n.mu.Unlock()
		n.retire(b)
		if a.sess.GoingAway() || n.primary(key) != a {
			t.Fatal("retirement truncated the lease")
		}
		n.measurePathsOnce(now.Add(12 * time.Second))
		if n.primary(key) != b {
			t.Fatal("expired lease suppressed native selection")
		}
	})
}

func TestManagedNoImplicitPromotion(t *testing.T) {
	for _, direct := range []bool{false, true} {
		name := "relay"
		if direct {
			name = "direct"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n, key := managedTarget(t)
				incumbent := trackManaged(t, n, key, 1, "wss://a.invalid/", 150*time.Millisecond)
				trackManaged(t, n, key, 2, "wss://b.invalid/", 10*time.Millisecond)
				if direct {
					incumbent = trackManaged(t, n, key, 3, "", 150*time.Millisecond)
				}
				if moves, last := primaryChanges(n, key, 24*time.Second); moves != 0 || last != incumbent {
					t.Fatalf("unleased relay took over: %d moves", moves)
				}
			})
		})
	}
}

func TestManagedLegacyComparison(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, key := managedTarget(t)
		direct := trackManaged(t, n, key, 1, "", 150*time.Millisecond)
		legacy, _ := latencyConn(t, n, Peer{Key: key, Role: RoleOwner, Relayed: true, Forwarded: true}, 10*time.Millisecond, "wss://legacy.invalid/")
		legacy.features = featureAlternates
		// Compare native choices separately from retirement of legacy relays.
		for i := range minSamples {
			direct.rtts.take(150*time.Millisecond, uint64(i+1))
			legacy.rtts.take(10*time.Millisecond, uint64(i+1))
		}
		p := &pathPeer{}
		usable := []*Conn{direct, legacy}
		now := time.Now()
		if n.comparePathsLocked(p, direct, usable, now) || !n.comparePathsLocked(p, direct, usable, now.Add(n.cfg.PathRTT.Window)) || p.chosen != legacy {
			t.Fatal("legacy RTT selection changed")
		}
	})
}
