package keywire

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/wspath"
)

type device struct {
	kp  Keypair
	net *Network
	url string
}

var testSigner = NewSigner([32]byte{42})
var testNetwork = GenesisNetwork(testSigner.Public())

func newDevice(t testing.TB, network NetworkID, mod ...func(*Limits)) *device {
	t.Helper()
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	l := DefaultLimits()
	for _, m := range mod {
		m(&l)
	}
	n, err := New(Config{App: testApp, Network: network, Keypair: kp, Roster: networkRoster(t, network), Limits: l})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(n)
	t.Cleanup(func() { _ = n.Close(); srv.Close() })
	return &device{kp: kp, net: n, url: "ws" + strings.TrimPrefix(srv.URL, "http")}
}

func networkRoster(t testing.TB, network NetworkID, keys ...Key) *Roster {
	t.Helper()
	r, err := OpenRoster(network, MemoryRosterStore(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if network == testNetwork {
		grantTest(t, r, testSigner, Grant{Kind: GrantOwnerAdd, Signing: testSigner.Public(), Noise: Key{99}, Name: "Node"})
		for _, key := range keys {
			admitKey(t, r, key)
		}
	}
	return r
}

func admitKey(t testing.TB, r *Roster, key Key) {
	t.Helper()
	grantTest(t, r, testSigner, Grant{Kind: GrantMember, Noise: key, Name: "Phone", Expires: time.Now().Add(24 * time.Hour)})
}

func testCtx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return c
}

func TestDialAcceptEcho(t *testing.T) {
	server := newDevice(t, testNetwork)
	client := newDevice(t, testNetwork)
	admitKey(t, server.net.cfg.Roster, client.kp.Public)

	go func() {
		c, err := server.net.acceptConn(testCtx(t))
		if err != nil {
			return
		}
		st, err := c.acceptStream(testCtx(t))
		if err != nil {
			return
		}
		if c.Peer().Key != client.kp.Public || c.Peer().Role != RoleMember || c.Peer().Name != "Phone" {
			st.Reset(1)
			return
		}
		_, _ = io.Copy(st, st)
		_ = st.CloseWrite()
	}()

	c, err := client.net.dial(testCtx(t), server.url, server.kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	if c.Peer().Role != 0 || c.Peer().Name != "" {
		t.Fatal("unknown dialed peer has roster metadata")
	}
	st, err := c.OpenStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	_ = st.CloseWrite()
	got, err := io.ReadAll(st)
	if err != nil || string(got) != "hello" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestHandshakeRejections(t *testing.T) {
	t.Run("not admitted", func(t *testing.T) {
		server := newDevice(t, testNetwork)
		client := newDevice(t, testNetwork)
		if _, err := client.net.dial(testCtx(t), server.url, server.kp.Public); err == nil {
			t.Fatal("dial succeeded")
		}
	})
	t.Run("other network", func(t *testing.T) {
		server := newDevice(t, testNetwork)
		client := newDevice(t, NetworkID{2})
		if _, err := client.net.dial(testCtx(t), server.url, server.kp.Public); err == nil {
			t.Fatal("dial succeeded")
		}
	})
	t.Run("unexpected server key", func(t *testing.T) {
		server := newDevice(t, testNetwork)
		other := newDevice(t, testNetwork)
		client := newDevice(t, testNetwork)
		if _, err := client.net.dial(testCtx(t), server.url, other.kp.Public); err == nil {
			t.Fatal("dial succeeded")
		}
	})
	t.Run("unknown version", func(t *testing.T) {
		server := newDevice(t, testNetwork)
		ws, err := wspath.Dial(testCtx(t), server.url, maxWireMessage)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ws.Close() })
		if err := ws.Write(testCtx(t), []byte{99, patternIK, 0}); err != nil {
			t.Fatal(err)
		}
		if _, err := ws.Read(testCtx(t)); err == nil {
			t.Fatal("server replied to an unknown version")
		}
	})
}

func TestPendingHandshakeLimit(t *testing.T) {
	server := newDevice(t, testNetwork, func(l *Limits) { l.PendingHandshakes = 1 })

	// Occupy the only slot with a connection that never sends.
	idle, err := wspath.Dial(testCtx(t), server.url, maxWireMessage)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = idle.Close() })

	resp, err := http.Get("http" + strings.TrimPrefix(server.url, "ws"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("got %d, want 503", resp.StatusCode)
	}
}

func TestHandshakeTimeout(t *testing.T) {
	server := newDevice(t, testNetwork, func(l *Limits) { l.HandshakeTimeout = 50 * time.Millisecond })
	idle, err := wspath.Dial(testCtx(t), server.url, maxWireMessage)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = idle.Close() })
	if _, err := idle.Read(testCtx(t)); err == nil {
		t.Fatal("server kept a silent connection open")
	}
}

func TestCloseEndsConnections(t *testing.T) {
	server := newDevice(t, testNetwork)
	client := newDevice(t, testNetwork)
	admitKey(t, server.net.cfg.Roster, client.kp.Public)
	c, err := client.net.dial(testCtx(t), server.url, server.kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := server.net.acceptConn(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	_ = server.net.Close()
	for _, conn := range []*Conn{sc, c} {
		select {
		case <-conn.Done():
		case <-time.After(2 * time.Second):
			t.Fatal("connection still open after Close")
		}
	}
}

func TestBaseContextCancellationEndsConnections(t *testing.T) {
	server := newDevice(t, testNetwork)
	client := newDevice(t, testNetwork)
	admitKey(t, server.net.cfg.Roster, client.kp.Public)
	base, cancel := context.WithCancel(testCtx(t))
	t.Cleanup(cancel)
	srv := httptest.NewUnstartedServer(server.net)
	srv.Config.BaseContext = func(net.Listener) context.Context { return base }
	srv.Start()
	t.Cleanup(srv.Close)
	c, err := client.net.dial(testCtx(t), "ws"+strings.TrimPrefix(srv.URL, "http"), server.kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := server.net.acceptConn(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	for _, conn := range []*Conn{sc, c} {
		select {
		case <-conn.Done():
		case <-time.After(2 * time.Second):
			t.Fatal("connection still open after BaseContext cancellation")
		}
	}
}

// Zero limits take their defaults; negative ones, and timings that cannot
// work, are refused.
func TestLimitsNormalize(t *testing.T) {
	var zero Limits
	if err := zero.normalize(); err != nil || zero != DefaultLimits() {
		t.Fatalf("zero limits: %+v, %v", zero, err)
	}
	for name, l := range map[string]Limits{
		"negative streams":           {MaxStreams: -1},
		"negative timeout":           {HandshakeTimeout: -time.Second},
		"keepalive not shorter":      {KeepAlive: time.Minute, IdleTimeout: time.Minute},
		"pair idle not shorter":      {PairIdle: 3 * time.Minute},
		"negative accept queue":      {AcceptQueue: -1},
		"negative stall timeout":     {StallTimeout: -1},
		"negative extension streams": {ExtensionStreams: -1},
		"stream window too small":    {StreamWindow: 1 << 19},
		"stream window too large":    {StreamWindow: 16<<20 + 1},
		"conn window too small":      {ConnWindow: 1 << 20},
		"conn window too large":      {ConnWindow: 64<<20 + 1},
	} {
		if err := l.normalize(); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	// A connection serves extension streams up to its own bound unless told
	// fewer: a client's subscriptions would leave its requests none.
	wide := Limits{MaxStreams: 1024}
	if err := wide.normalize(); err != nil || wide.ExtensionStreams != 1024 {
		t.Errorf("extension streams with MaxStreams 1024: %d, %v", wide.ExtensionStreams, err)
	}
	widest := Limits{StreamWindow: 16 << 20, ConnWindow: 64 << 20}
	if err := widest.normalize(); err != nil {
		t.Errorf("widest windows: %v", err)
	}
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: networkRoster(t, testNetwork), Limits: Limits{KeepAlive: -1}}); err == nil {
		t.Error("New took negative limits")
	}
}
