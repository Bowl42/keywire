package keywire

import (
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestManagedRelayStreams(t *testing.T) {
	for _, modern := range []bool{true, false} {
		name := "mixed"
		if modern {
			name = "upgraded"
		}
		t.Run(name, func(t *testing.T) {
			f := newForwardFixture(t, nil)
			var sites []string
			var relays []*Relay
			for range 2 {
				r := relayTestServer(t, RelayConfig{})
				relays = append(relays, r)
				srv := httptest.NewServer(r)
				t.Cleanup(srv.Close)
				sites = append(sites, "ws"+strings.TrimPrefix(srv.URL, "http")+"/")
			}
			start := func(d *device, managed bool) *Network {
				n, err := New(Config{Network: testNetwork, App: testApp, Keypair: d.kp, Roster: d.net.cfg.Roster, Limits: DefaultLimits(), Passive: true, Relays: func() []string { return sites }, PathRTT: PathRTT{Managed: managed}})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = n.Close() })
				waitFor(t, "relay registrations", func() bool { return relayConn(n, sites[0]) != nil && relayConn(n, sites[1]) != nil })
				return n
			}
			a, b := start(f.a, true), start(f.b, modern)
			key := f.b.kp.Public
			node, ok := a.cfg.Roster.NodeOf(key)
			if !ok {
				t.Fatal("missing owner")
			}
			// The client sees its carrier before the relay publishes the node.
			reverse, ok := b.cfg.Roster.NodeOf(f.a.kp.Public)
			if !ok {
				t.Fatal("missing reverse owner")
			}
			for _, r := range relays {
				waitFor(t, "relay destinations", func() bool {
					r.mu.Lock()
					defer r.mu.Unlock()
					return r.nodes[relayNode{testNetwork, node}] != nil && r.nodes[relayNode{testNetwork, reverse}] != nil
				})
			}
			ctx := testCtx(t)
			var c *Conn
			var err error
			if modern {
				original, e := b.dialRelayed(ctx, sites[0], reverse)
				if e != nil {
					t.Fatal(e)
				}
				waitFor(t, "remote path", func() bool { return a.primary(key) != nil })
				c = a.primary(key)
				if b.PreferRelay(f.a.kp.Public, original.id, original.id, time.Now().Add(10*time.Second)) {
					t.Fatal("idle lease")
				}
			} else {
				c, err = a.dialRelayed(ctx, sites[0], node)
			}
			if err != nil {
				t.Fatal(err)
			}
			st, err := a.OpenStream(ctx, key)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = st.Close() }()
			if _, err = st.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
			read, err := b.AcceptStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = read.Close() }()
			if !modern {
				if len(a.RelayCandidates(key)) != 0 || !errors.Is(a.ProbeRelay(ctx, key, sites[1]), ErrUnreachable) {
					t.Fatal("mixed peer enabled")
				}
				return
			}
			if err = a.ProbeRelay(ctx, key, sites[1]); err != nil {
				t.Fatal(err)
			}
			b.measurePathsOnce(time.Now())
			if cur := b.primary(f.a.kp.Public); cur == nil || cur.via != sites[0] || cur.sess.GoingAway() {
				t.Fatal("probe displaced remote incumbent")
			}
			paths := a.RelayCandidates(key)
			if len(paths) != 2 {
				t.Fatalf("paths: %+v", paths)
			}
			var next uint64
			for _, p := range paths {
				if !p.Current {
					next = p.ID
				}
			}
			until := time.Now().Add(5 * time.Second)
			if a.PreferRelay(key, 0, next, until) || a.PreferRelay(key, c.id, next, time.Now().Add(-time.Second)) {
				t.Fatal("stale promotion")
			}
			if !a.PreferRelay(key, c.id, next, until) {
				t.Fatalf("failed promotion: %+v", paths)
			}
			newStream, err := a.OpenStream(ctx, key)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = newStream.Close() }()
			if newStream.conn.id != next || st.conn != c {
				t.Fatal("streams on wrong generation")
			}
			if _, err = st.Write([]byte("y")); err != nil {
				t.Fatal(err)
			}
			var got [2]byte
			if _, err = io.ReadFull(read, got[:]); err != nil || string(got[:]) != "xy" {
				t.Fatalf("drain: %q %v", got, err)
			}
			direct, remote := connectForwardTest(t, &device{kp: f.a.kp, net: a}, &device{kp: f.b.kp, net: b})
			if b.primary(f.a.kp.Public) != remote || a.primary(key) != direct || a.PreferRelay(key, next, next, until) {
				t.Fatal("relay lease masked direct link")
			}
		})
	}
}

func TestManagedReplyToLegacy(t *testing.T) {
	cfg := newForwardFixture(t, nil).a.net.cfg
	cfg.PathRTT.Managed = true
	if cfg.features()&featureManaged == 0 || replyFeatures(cfg.features(), 0) != 0 {
		t.Fatal("feature negotiation")
	}
	for _, bits := range []uint64{0, featureAlternates, featureManaged} {
		n := Network{cfg: cfg}
		if n.managed(&Conn{peer: Peer{Role: RoleOwner}, features: bits}) {
			t.Fatal(bits)
		}
	}
}

func TestExistingExtensionDoesNotDial(t *testing.T) {
	f := newForwardFixture(t, nil)
	n, err := New(Config{Network: testNetwork, App: testApp, Keypair: f.b.kp, Roster: f.b.net.cfg.Roster, Limits: DefaultLimits(), Passive: true, Extensions: []Extension{{Service: FirstExtensionService, Serve: func(_ *Conn, st *Stream) { _ = st.Close() }}}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n.Close() }()
	if _, err = n.OpenExistingExtensionStream(t.Context(), f.a.kp.Public, FirstExtensionService); !errors.Is(err, ErrUnreachable) {
		t.Fatal(err)
	}
	if n.Connected(f.a.kp.Public) {
		t.Fatal("unexpected dial")
	}
}
