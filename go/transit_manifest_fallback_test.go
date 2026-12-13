package keywire

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// countingTerminal is the terminal site's HTTP face: it counts what reaches
// it, answers the capability request as a test says, and passes the rest to
// the real relay behind it.
type countingTerminal struct {
	relay                         *Relay
	mu                            sync.Mutex
	manifest                      func(http.ResponseWriter)
	capability, circuit, ordinary atomic.Int32
}

func (c *countingTerminal) serveManifest(f func(http.ResponseWriter)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.manifest = f
}

func (c *countingTerminal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == transitCapabilities:
		c.capability.Add(1)
		c.mu.Lock()
		f := c.manifest
		c.mu.Unlock()
		if f != nil {
			f(w)
			return
		}
	case strings.EqualFold(r.Header.Get("Upgrade"), "websocket"):
		if strings.Contains(r.Header.Get("Sec-WebSocket-Protocol"), transitProtocol) {
			c.circuit.Add(1)
		} else {
			c.ordinary.Add(1)
		}
	}
	c.relay.ServeHTTP(w, r)
}

// manifestFixture is transitFixture with the terminal behind a counting
// handler and its signing seed kept, to sign manifests of its own.
func manifestFixture(t *testing.T) (route Corridor, first *Relay, last *countingTerminal, lastSeed [32]byte) {
	t.Helper()
	route = Corridor{Network: testNetwork, local: true}
	var configs [2]RelayConfig
	var servers [2]*httptest.Server
	var seeds [2][32]byte
	for i, site := range []*TransitEndpoint{&route.First, &route.Last} {
		k, err := GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		servers[i] = httptest.NewUnstartedServer(nil)
		seeds[i] = [32]byte(priv.Seed())
		*site = TransitEndpoint{Noise: k.Public, Sign: [32]byte(pub), URL: "ws://" + servers[i].Listener.Addr().String() + "/", Generation: 1}
		configs[i] = RelayConfig{Keypair: k, Transit: &TransitSite{Terminal: i == 1, SigningSeed: seeds[i]}}
	}
	for i, s := range servers {
		configs[i].Transit.Route = route
		r := relayTestServer(t, configs[i])
		if i == 0 {
			first = r
			s.Config.Handler = r
		} else {
			last = &countingTerminal{relay: r}
			s.Config.Handler = last
		}
		s.Start()
		t.Cleanup(s.Close)
	}
	return route, first, last, seeds[1]
}

// A caller that cannot get a valid manifest from the terminal gets no
// circuit, and does not make up for it with an ordinary connection: nothing
// but the capability request reaches the terminal, and the caller has no new
// connection to its destination. A valid manifest gives the circuit.
func TestTransitCallerNeverFallsBackWithoutAValidTerminalManifest(t *testing.T) {
	f := newForwardFixture(t, nil)
	route, firstSite, terminal, lastSeed := manifestFixture(t)
	sites := []string{route.First.URL, route.Last.URL}
	start := func(d *device, relays []string) *Network {
		n, err := New(Config{Network: testNetwork, App: testApp, Keypair: d.kp, Roster: d.net.cfg.Roster, Limits: DefaultLimits(), Passive: true, Relays: func() []string { return relays }, PathRTT: PathRTT{Managed: true}, Transit: &route})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close() })
		waitFor(t, "relay sessions", func() bool {
			for _, url := range relays {
				if relayConn(n, url) == nil {
					return false
				}
			}
			return true
		})
		return n
	}
	// The caller knows the terminal only through the corridor, so an ordinary
	// dial to it would be a new connection, seen at the terminal.
	a, b := start(f.a, sites[:1]), start(f.b, sites)
	key := f.b.kp.Public
	node, _ := a.cfg.Roster.NodeOf(key)
	waitFor(t, "destination at the first site", func() bool {
		firstSite.mu.Lock()
		defer firstSite.mu.Unlock()
		return firstSite.nodes[relayNode{testNetwork, node}] != nil
	})
	waitFor(t, "delivery consent at the terminal", func() bool {
		terminal.relay.mu.Lock()
		defer terminal.relay.mu.Unlock()
		s := terminal.relay.nodes[relayNode{testNetwork, node}]
		return s != nil && s.transit && !s.registering
	})
	ctx := testCtx(t)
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
	connsToKey := func() int {
		a.mu.Lock()
		defer a.mu.Unlock()
		n := 0
		for c := range a.conns {
			if c.peer.Key == key {
				n++
			}
		}
		return n
	}

	// A refused circuit is not a lost heartbeat and leaves no lease.
	missed := func() (m uint64) {
		for _, p := range a.RelayCandidates(key) {
			m += p.Missed
		}
		return m
	}
	lease := func() time.Time {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.paths[key].lease
	}
	sign := func(seed [32]byte, prefix []byte, expires time.Time) []byte {
		b := binary.BigEndian.AppendUint64(prefix, uint64(expires.Unix()))
		return append(b, ed25519.Sign(ed25519.NewKeyFromSeed(seed[:]), b)...)
	}
	// The manifest is built when it is asked for, so none has aged.
	serve := func(build func() []byte) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) { _, _ = w.Write(build()) }
	}
	other := func(edit func(*Corridor)) Corridor {
		r := route
		edit(&r)
		return r
	}
	anotherSeed := [32]byte{7}
	// Absolute baselines: a fallback that lands after its subtest has
	// returned still moves them.
	baseOrdinary, baseConns := terminal.ordinary.Load(), connsToKey()
	for _, tc := range []struct {
		name  string
		serve func(http.ResponseWriter)
		want  error
	}{
		{"missing", func(w http.ResponseWriter) { w.WriteHeader(http.StatusNotFound) }, ErrUnreachable},
		{"expired", serve(func() []byte { return sign(lastSeed, route.prefix(2), time.Now().Add(-time.Minute)) }), ErrRefused},
		{"wrong corridor", serve(func() []byte {
			return sign(lastSeed, other(func(r *Corridor) { r.Network = NetworkID{9} }).prefix(2), time.Now().Add(time.Minute))
		}), ErrRefused},
		{"wrong role", serve(func() []byte { return sign(lastSeed, route.prefix(1), time.Now().Add(time.Minute)) }), ErrRefused},
		{"wrong generation", serve(func() []byte {
			return sign(lastSeed, other(func(r *Corridor) { r.Last.Generation++ }).prefix(2), time.Now().Add(time.Minute))
		}), ErrRefused},
		{"signed by another key", serve(func() []byte { return sign(anotherSeed, route.prefix(2), time.Now().Add(time.Minute)) }), ErrRefused},
		{"corrupt signature", serve(func() []byte {
			m := sign(lastSeed, route.prefix(2), time.Now().Add(time.Minute))
			m[len(m)-1] ^= 1
			return m
		}), ErrRefused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			terminal.serveManifest(tc.serve)
			asked, circuits, ordinary, conns, lost := terminal.capability.Load(), terminal.circuit.Load(), terminal.ordinary.Load(), connsToKey(), missed()
			err := a.ProbeTransit(ctx, key)
			if err == nil || !errors.Is(err, tc.want) {
				t.Fatalf("probe: %v, want %v", err, tc.want)
			}
			if terminal.capability.Load() == asked {
				t.Fatal("the terminal's manifest was never asked for")
			}
			if terminal.circuit.Load() != circuits {
				t.Fatal("a circuit leg reached the terminal")
			}
			if terminal.ordinary.Load() != ordinary {
				t.Fatal("an ordinary connection reached the terminal")
			}
			if connsToKey() != conns {
				t.Fatal("the caller opened another connection to its destination")
			}
			if a.primary(key) != primary {
				t.Fatal("primary changed")
			}
			if missed() != lost || !lease().IsZero() {
				t.Fatal("the refused circuit counted as a loss or left a lease")
			}
		})
	}

	t.Run("valid", func(t *testing.T) {
		terminal.serveManifest(nil)
		circuits, ordinary := terminal.circuit.Load(), terminal.ordinary.Load()
		if err := a.ProbeTransit(ctx, key); err != nil {
			t.Fatal(err)
		}
		if terminal.circuit.Load() != circuits+1 || terminal.ordinary.Load() != ordinary {
			t.Fatalf("circuit legs %d, ordinary dials %d", terminal.circuit.Load()-circuits, terminal.ordinary.Load()-ordinary)
		}
		for _, p := range a.RelayCandidates(key) {
			if p.Second == sites[1] {
				return
			}
		}
		t.Fatal("no circuit candidate")
	})

	// Give a delayed, asynchronous fallback time to arrive: only the valid
	// circuit may have added anything.
	time.Sleep(500 * time.Millisecond)
	if got := terminal.ordinary.Load(); got != baseOrdinary {
		t.Fatalf("%d ordinary connections reached the terminal after setup", got-baseOrdinary)
	}
	if got := connsToKey(); got != baseConns+1 {
		t.Fatalf("the caller's connections to its destination grew by %d, want 1 (the valid circuit)", got-baseConns)
	}
}
