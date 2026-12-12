package keywire

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"testing"
	"time"
)

func transitFixture(t *testing.T, n NetworkID) (Corridor, *Relay, *Relay) {
	t.Helper()
	c := Corridor{Network: n, local: true}
	var configs [2]RelayConfig
	var servers [2]*httptest.Server
	for i, site := range []*TransitEndpoint{&c.First, &c.Last} {
		k, err := GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		servers[i] = httptest.NewUnstartedServer(nil)
		*site = TransitEndpoint{Noise: k.Public, Sign: [32]byte(pub), URL: "ws://" + servers[i].Listener.Addr().String() + "/", Generation: 1}
		configs[i] = RelayConfig{Keypair: k, Transit: &TransitSite{Terminal: i == 1, SigningSeed: [32]byte(priv.Seed())}}
	}
	var rs [2]*Relay
	for i, s := range servers {
		configs[i].Transit.Route = c
		rs[i] = relayTestServer(t, configs[i])
		s.Config.Handler = rs[i]
		s.Start()
		t.Cleanup(s.Close)
	}
	return c, rs[0], rs[1]
}

func TestTransitOwner(t *testing.T) {
	for _, modern := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy", true: "managed"}[modern], func(t *testing.T) {
			f := newForwardFixture(t, nil)
			route, aSite, bSite := transitFixture(t, testNetwork)
			sites := []string{route.First.URL, route.Last.URL}
			start := func(d *device, opt bool) *Network {
				cfg := Config{Network: testNetwork, App: testApp, Keypair: d.kp, Roster: d.net.cfg.Roster, Limits: DefaultLimits(), Passive: true, Relays: func() []string { return sites }, PathRTT: PathRTT{Managed: true}}
				if opt {
					cfg.Transit = &route
				}
				n, err := New(cfg)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = n.Close() })
				waitFor(t, "sites", func() bool { return relayConn(n, sites[0]) != nil && relayConn(n, sites[1]) != nil })
				return n
			}
			a, b := start(f.a, true), start(f.b, modern)
			key := f.b.kp.Public
			node, _ := a.cfg.Roster.NodeOf(key)
			reverseNode, _ := b.cfg.Roster.NodeOf(f.a.kp.Public)
			waitFor(t, "primary destination registration", func() bool {
				aSite.mu.Lock()
				defer aSite.mu.Unlock()
				return aSite.nodes[relayNode{testNetwork, node}] != nil
			})
			if modern {
				waitFor(t, "delivery consent", func() bool {
					bSite.mu.Lock()
					defer bSite.mu.Unlock()
					forward := bSite.nodes[relayNode{testNetwork, node}]
					reverse := bSite.nodes[relayNode{testNetwork, reverseNode}]
					return forward != nil && reverse != nil && forward.transit && reverse.transit && !forward.registering && !reverse.registering
				})
			}
			ctx := testCtx(t)
			if modern && !a.registerCircuit(ctx, relayConn(a, sites[1]), route) {
				t.Fatal("repeat registration failed")
			}
			primary, err := a.dialRelayed(ctx, sites[0], node)
			if err != nil {
				t.Fatal(err)
			}
			s, err := a.OpenStream(ctx, key)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			if _, err = s.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
			old, err := b.AcceptStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = old.Close() }()
			held := StreamRoute{ConnID: primary.ID(), MuxID: s.MuxID(), Kind: "relayed", Via: sites[0]}
			if s.Route() != held {
				t.Fatal("wrong single-site route")
			}
			err = a.ProbeTransit(ctx, key)
			if !modern {
				if err == nil || a.primary(key) != primary {
					t.Fatal("legacy destination accepted")
				}
				var buf [1]byte
				if _, err := io.ReadFull(old, buf[:]); err != nil || buf[0] != 'x' {
					t.Fatal("original stream interrupted", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var next uint64
			for _, p := range a.RelayCandidates(key) {
				if p.Second == sites[1] {
					next = p.ID
				}
			}
			if next == 0 || a.primary(key) != primary || !a.PreferRelay(key, primary.id, next, time.Now().Add(time.Minute)) {
				t.Fatalf("promotion: %+v", a.RelayCandidates(key))
			}
			out, err := a.OpenStream(ctx, key)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = out.Close() }()
			promoted := StreamRoute{ConnID: next, MuxID: out.MuxID(), Kind: "relayed", Via: sites[0], Second: sites[1]}
			if s.Route() != held || out.Route() != promoted || next == held.ConnID {
				t.Fatal("wrong generation")
			}
			payload := bytes.Repeat([]byte("transit"), 60000)
			done := make(chan error, 1)
			go func() { _, err := out.Write(payload); done <- err }()
			in, err := b.AcceptStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = in.Close() }()
			if r := in.Route(); r.Kind != "relayed" || r.Via != "" || r.Second != "" {
				t.Fatal("inbound sites exposed")
			}
			buf := make([]byte, len(payload))
			if _, err = io.ReadFull(in, buf); err != nil || !bytes.Equal(payload, buf) {
				t.Fatal("payload", err)
			}
			if err = <-done; err != nil {
				t.Fatal(err)
			}
			if !a.PreferRelay(key, next, primary.id, time.Now().Add(time.Minute)) {
				t.Fatal("rollback")
			}
			if _, err = io.ReadFull(old, buf[:1]); err != nil || buf[0] != 'x' {
				t.Fatal("original stream interrupted")
			}
			for _, r := range []*Relay{aSite, bSite} {
				r.mu.Lock()
				active := len(r.transit.active)
				r.mu.Unlock()
				if active != 1 {
					t.Fatal(active)
				}
			}
			reverse := f.a.kp.Public
			b.pathUsed(reverse)
			if err = b.ProbeTransit(ctx, reverse); err != nil {
				t.Fatal(err)
			}
			found := false
			for _, p := range b.RelayCandidates(reverse) {
				if p.Second == sites[1] {
					found = true
				}
			}
			if !found {
				t.Fatal("inbound circuit blocked local probe")
			}
			if aSite.DrainTransit() != 2 || route.check(ctx, false) == nil {
				t.Fatal("drain left site advertised")
			}
			if s.Route() != held || out.Route() != promoted {
				t.Fatal("route changed while the site drained")
			}
			if !a.PreferRelay(key, primary.id, next, time.Now().Add(time.Minute)) {
				t.Fatal("second promotion")
			}
			_ = a.primary(key).Close()
			waitFor(t, "fallback after circuit loss", func() bool { return a.primary(key) == primary })
			if s.Route() != held || out.Route() != promoted {
				t.Fatal("route changed after the rollback")
			}
			_ = primary.Close()
			waitForwardClosed(t, primary, out.conn)
			if s.Route() != held || out.Route() != promoted {
				t.Fatal("route changed after retirement")
			}
		})
	}
}

func TestTransitGuest(t *testing.T) {
	var route Corridor
	var last *Relay
	f := newRevFixture(t, func(cfg *Config) {
		route, _, last = transitFixture(t, cfg.Network)
		cfg.Transit = &route
		cfg.Relays = func() []string { return []string{route.Last.URL} }
		cfg.GuestRosters, cfg.OnGuestRosterError, cfg.AnonymousGuestsOnly = nil, nil, true
	})
	waitFor(t, "guest destination", func() bool {
		last.mu.Lock()
		defer last.mu.Unlock()
		s := last.nodes[relayNode{route.Network, NodeID{90}}]
		return s != nil && s.transit
	})
	dial := func(seed byte) (*Conn, error) {
		anon := guestKey(seed)
		share, err := f.node.SignShare([16]byte{seed}, Grantee{ID: [32]byte(anon.Public), Anonymous: true}, []byte("grant"), time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		return DialAnonymousTransit(testCtx(t), testApp, route, f.cfg.Keypair.Public, anon, share)
	}
	// Pairing uses a separate quota even if all pairing slots are occupied.
	last.mu.Lock()
	var pairs []*relaySession
	for range last.cfg.GuestSessionsPerGrantee {
		s := &relaySession{network: route.Network, conn: &Conn{peer: Peer{Role: RoleGuest, Guest: &GuestPeer{pairing: true, Anonymous: true}}}}
		last.sessions[s] = struct{}{}
		pairs = append(pairs, s)
	}
	last.mu.Unlock()
	defer func() {
		last.mu.Lock()
		for _, s := range pairs {
			delete(last.sessions, s)
		}
		last.mu.Unlock()
	}()
	for _, i := range []byte{72, 73} {
		c, err := dial(i)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
	}
	if _, err := dial(74); err == nil {
		t.Fatal("rotated caller escaped shared cap")
	}
	last.mu.Lock()
	defer last.mu.Unlock()
	if len(last.transit.active) != 2 {
		t.Fatal("terminal quota")
	}
}

func TestTransitCapabilities(t *testing.T) {
	route, a, _ := transitFixture(t, testNetwork)
	now := time.Now()
	data := a.cfg.Transit.manifest(now)
	if bytes.Contains(data, testNetwork[:]) || !route.verifyManifest(data, false, now) || route.verifyManifest(data, true, now) || route.verifyManifest(data, false, now.Add(time.Minute)) {
		t.Fatal("capability scope")
	}
	route.Last.Generation++
	if route.verifyManifest(data, false, now) {
		t.Fatal("accepted old generation")
	}
	old := httptest.NewServer(relayTestServer(t, RelayConfig{}))
	defer old.Close()
	route.First.URL = "ws" + old.URL[4:]
	if route.check(testCtx(t), false) == nil {
		t.Fatal("legacy relay opted in")
	}
}

func TestTransitStopReading(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	l := &transitLink{path: newFramedStream(a), credit: make(chan struct{}, 2), done: make(chan struct{})}
	for range 2 {
		if err := l.takeCredit(time.Second); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.takeCredit(time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if _, err := b.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("credit timeout left peer open", err)
	}
}
