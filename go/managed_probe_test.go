package keywire

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

const (
	probeA = "wss://a.invalid/"
	probeB = "wss://b.invalid/"
	probeC = "wss://c.invalid/"
)

// Registrations wait for cancellation, so a probe can be held in acquireRelay
// without a live socket or a wall-clock deadline.
func probeTarget(t *testing.T) (*Network, Key) {
	t.Helper()
	d := newForwardDevice(t)
	r := d.net.cfg.Roster
	key := Key{4}
	for i, k := range []Key{d.kp.Public, key} {
		b := byte(4 + i)
		grantTest(t, r, testSigner, Grant{Kind: GrantOwnerAdd, Signing: NewSigner([32]byte{b}).Public(), Noise: k, Node: NodeID{b}, Name: "Owner"})
	}
	n, err := New(Config{App: testApp, Network: testNetwork, Keypair: d.kp, Roster: r, Passive: true,
		PathRTT:   PathRTT{Managed: true, Alternates: 1},
		Relays:    func() []string { return []string{probeA, probeB, probeC} },
		relayDial: func(ctx context.Context, _ string) (*Conn, error) { <-ctx.Done(); return nil, ctx.Err() },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	n.pathUsed(key)
	return n, key
}

func probePath(t *testing.T, n *Network, key Key, site string, id byte, outgoing, managed bool) *Conn {
	t.Helper()
	peer := n.cfg.Roster.peer(key)
	peer.Relayed, peer.Forwarded = true, true
	c, _ := latencyConn(t, n, peer, time.Millisecond, site)
	c.id, c.hash, c.features, c.dialer = uint64(id), []byte{id}, featureAlternates, outgoing
	if managed {
		c.features |= featureManaged
	}
	return n.track(c, !outgoing)
}

func TestManagedProbeConcurrent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, key := probeTarget(t)
		a := probePath(t, n, key, probeA, 1, true, true)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan error, 1)
		go func() { result <- n.ProbeRelay(ctx, key, probeB) }()
		synctest.Wait()
		if n.pathDials.Load() != 1 {
			t.Fatal("first probe not pending")
		}
		if err := n.ProbeRelay(t.Context(), key, probeC); !errors.Is(err, ErrBusy) {
			t.Errorf("concurrent probe: %v", err)
		}
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		if n.pathDials.Load() != 0 || n.primary(key) != a {
			t.Fatal("cancellation leaked a slot or displaced primary")
		}
		if err := n.ProbeRelay(t.Context(), key, probeA); err != nil {
			t.Fatal(err)
		}
	})
}

func TestManagedProbeAnchor(t *testing.T) {
	for _, outgoing := range []bool{true, false} {
		name := "inbound-current"
		if outgoing {
			name = "outbound-current"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n, key := probeTarget(t)
				a := probePath(t, n, key, probeA, 1, outgoing, true)
				b := probePath(t, n, key, probeB, 2, !outgoing, true)
				if n.primary(key) != a || anchorOf([]*Conn{a, b}) != b {
					t.Fatal("expected separate incumbent and anchor")
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				result := make(chan error, 1)
				go func() { result <- n.ProbeRelay(ctx, key, probeC) }()
				synctest.Wait()
				cancel()
				want := error(context.Canceled)
				if outgoing {
					want = ErrBusy
				}
				if err := <-result; !errors.Is(err, want) {
					t.Fatalf("probe: %v, want %v", err, want)
				}
				if n.primary(key) != a || n.pathDials.Load() != 0 {
					t.Fatal("probe changed primary or leaked capacity")
				}
			})
		})
	}
}

func TestManagedProbeSameSiteLegacy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, key := probeTarget(t)
		a := probePath(t, n, key, probeA, 2, true, true)
		probePath(t, n, key, probeB, 1, false, false)
		// A live legacy connection at B cannot satisfy a managed probe.
		seedRelayLease(n, key, a, time.Now().Add(12*time.Second))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan error, 1)
		go func() { result <- n.ProbeRelay(ctx, key, probeB) }()
		synctest.Wait()
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatalf("expected fresh attempt, got %v", err)
		}
		if n.primary(key) != a {
			t.Fatal("legacy path displaced current")
		}
	})
}

func TestManagedProbeMember(t *testing.T) {
	f := newForwardFixture(t, nil)
	cfg := f.client.net.cfg
	cfg.PathRTT.Managed = true
	cfg.Relays = func() []string { return []string{probeA} }
	caller := Network{cfg: cfg}
	if err := caller.ProbeRelay(t.Context(), f.a.kp.Public, probeA); !errors.Is(err, ErrNotAdmitted) {
		t.Fatalf("member caller: %v", err)
	}
}

func TestManagedProbeAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, key := probeTarget(t)
		a := probePath(t, n, key, probeA, 1, true, true)
		member := Key{78}
		admitKey(t, n.cfg.Roster, member)
		for _, tc := range []struct {
			key  Key
			site string
		}{{key, "wss://outside.invalid/"}, {Key{77}, probeB}, {member, probeB}} {
			if err := n.ProbeRelay(t.Context(), tc.key, tc.site); !errors.Is(err, ErrNotAdmitted) {
				t.Fatal(err)
			}
		}
		n.pathDials.Store(maxPathDials)
		if err := n.ProbeRelay(t.Context(), key, probeB); !errors.Is(err, ErrBusy) || n.pathDials.Load() != maxPathDials {
			t.Fatal("global quota", err)
		}
		n.pathDials.Store(0)
		n.mu.Lock()
		n.paths[key].used = time.Now().Add(-inUseFor)
		n.mu.Unlock()
		if err := n.ProbeRelay(t.Context(), key, probeB); !errors.Is(err, ErrUnreachable) {
			t.Fatal("idle", err)
		}
		if n.pathDials.Load() != 0 || n.primary(key) != a {
			t.Fatal("rejected probe changed state")
		}
	})
}

func TestManagedProbeLockOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, key := probeTarget(t)
		probePath(t, n, key, probeA, 1, true, true)
		probePath(t, n, key, probeB, 2, true, true)
		synctest.Wait()
		// No concurrent scheduler tick in this frozen clock. Admit invokes
		// the roster clock while holding the roster mutex.
		r := n.cfg.Roster
		r.mu.Lock()
		now := r.now
		r.now = func() time.Time {
			if !n.mu.TryLock() {
				t.Error("network lock held during roster lookup")
			} else {
				n.mu.Unlock()
			}
			return now()
		}
		r.mu.Unlock()
		defer func() { r.mu.Lock(); r.now = now; r.mu.Unlock() }()
		_ = n.RelayCandidates(key)
		if err := n.ProbeRelay(t.Context(), key, probeA); err != nil {
			t.Fatal(err)
		}
		n.measurePathsOnce(time.Now())
	})
}
