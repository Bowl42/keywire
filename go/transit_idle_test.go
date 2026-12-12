package keywire

import (
	"io"
	"testing"
	"time"
)

type transitPair struct {
	a, b        *Network
	first, last *Relay
	route       Corridor
	key         Key
	node        NodeID
	primary     *Conn
}

type transitTargetMode int

const (
	registeredTarget transitTargetMode = iota
	legacyTarget
	delayedTarget
)

func newTransitPair(t *testing.T, mode transitTargetMode) *transitPair {
	t.Helper()
	f := newForwardFixture(t, nil)
	route, first, last := transitFixture(t, testNetwork)
	start := func(d *device, target transitTargetMode) *Network {
		sites := []string{route.First.URL}
		var transit *Corridor
		if target != legacyTarget {
			transit = &route
		}
		if target == registeredTarget {
			sites = append(sites, route.Last.URL)
		}
		n, err := New(Config{Network: testNetwork, App: testApp, Keypair: d.kp, Roster: d.net.cfg.Roster,
			Limits: DefaultLimits(), Passive: true, Transit: transit, PathRTT: PathRTT{Managed: target != legacyTarget, Alternates: 1},
			Relays: func() []string { return sites }})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close() })
		for _, site := range sites {
			waitFor(t, "carrier", func() bool { return relayConn(n, site) != nil })
		}
		return n
	}
	a, b := start(f.a, registeredTarget), start(f.b, mode)
	key := f.b.kp.Public
	node, _ := a.cfg.Roster.NodeOf(key)
	for _, r := range []*Relay{first, last} {
		if r == last && mode != registeredTarget {
			continue
		}
		waitFor(t, "destination registration", func() bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			s := r.nodes[relayNode{testNetwork, node}]
			return s != nil && (r == first || s.transit && !s.registering)
		})
	}
	primary, err := a.dialRelayed(testCtx(t), route.First.URL, node)
	if err != nil {
		t.Fatal(err)
	}
	a.pathUsed(key)
	return &transitPair{a, b, first, last, route, key, node, primary}
}

func (p *transitPair) active(t *testing.T, want int) {
	t.Helper()
	for _, r := range []*Relay{p.first, p.last} {
		waitFor(t, "transit reservations", func() bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			return len(r.transit.active) == want
		})
	}
}

func (p *transitPair) probe(t *testing.T) *Conn {
	t.Helper()
	if err := p.a.ProbeTransit(testCtx(t), p.key); err != nil {
		t.Fatal(err)
	}
	p.active(t, 1)
	p.a.mu.Lock()
	defer p.a.mu.Unlock()
	for c := range p.a.conns {
		if c.peer.Key == p.key && c.second == p.route.Last.URL && p.a.usableLocked(c) {
			return c
		}
	}
	t.Fatal("missing transit candidate")
	return nil
}

func TestTransitOnlyIdle(t *testing.T) {
	for _, tc := range []string{"unpromoted", "expired", "stream"} {
		t.Run(tc, func(t *testing.T) {
			p := newTransitPair(t, registeredTarget)
			c := p.probe(t)
			a, key := p.a, p.key
			var out, in *Stream
			if tc != "unpromoted" {
				if !a.PreferRelay(key, p.primary.id, c.id, time.Now().Add(10*time.Second)) {
					t.Fatal("lease")
				}
				if tc == "stream" {
					ctx := testCtx(t)
					var err error
					out, err = a.OpenStream(ctx, key)
					if err != nil || out.ConnID() != c.id {
						t.Fatal("stream", err)
					}
					if _, err = out.Write([]byte("a")); err != nil {
						t.Fatal(err)
					}
					in, err = p.b.AcceptStream(ctx)
					if err != nil {
						t.Fatal(err)
					}
				}
			}
			_ = p.primary.Close()
			a.measurePathsOnce(time.Now())
			if tc != "unpromoted" && a.primary(key) != c {
				t.Fatal("live lease lost")
			}
			// Advance only scheduler time. Real carriers and streams stay live.
			waitFor(t, "transit RTT", func() bool { _, samples := c.sess.RTTSample(); return samples > 0 })
			now := time.Now().Add(11 * time.Second)
			a.measurePathsOnce(now)
			if a.primary(key) != nil {
				t.Fatal("unleased transit became primary")
			}
			a.mu.Lock()
			lastUse, samples := c.pathUsed, c.rtts.seen
			a.mu.Unlock()
			if samples == 0 || c.sess.GoingAway() || c.Err() != nil {
				t.Fatal("unleased transit should remain measurable within the idle window")
			}
			now = now.Add(a.cfg.PathRTT.Window + alternateIdle + time.Second)
			a.measurePathsOnce(now)
			a.mu.Lock()
			refresh := c.pathUsed.Sub(lastUse)
			a.mu.Unlock()
			if refresh > 0 {
				t.Errorf("unleased transit refreshed by %v without demand", refresh)
			}
			if out != nil {
				if c.sess.GoingAway() || c.Err() != nil {
					t.Fatal("active stream retired")
				}
				if _, err := out.Write([]byte("b")); err != nil {
					t.Fatal(err)
				}
				var buf [2]byte
				if _, err := io.ReadFull(in, buf[:]); err != nil || string(buf[:]) != "ab" {
					t.Fatal("stream interrupted", err)
				}
				_ = out.Close()
				_ = in.Close()
				waitFor(t, "stream release", func() bool { return c.sess.StreamCount() == 0 })
				now = now.Add(time.Minute)
			}
			// Roster sync may briefly hold a service stream. Retry the same
			// sweep without extending the idle interval.
			waitFor(t, "idle transit retained", func() bool {
				a.measurePathsOnce(now)
				return c.sess.GoingAway() || c.Err() != nil
			})
			p.active(t, 0)
			t.Log("both reservations released")
			if _, err := a.dialRelayed(testCtx(t), p.route.First.URL, p.node); err != nil {
				t.Fatal(err)
			}
			a.pathUsed(key)
			p.probe(t)
			t.Log("new probe reserved both sites after single-site recovery")
		})
	}
}
