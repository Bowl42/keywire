package keywire

import (
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/wspath"
)

// relayReplaceFixture serves a Relay over WebSocket and starts Nodes that
// share one key and register at it.
func relayReplaceFixture(t *testing.T) (url string, start func() *Network) {
	t.Helper()
	f := newForwardFixture(t, nil)
	r, err := NewRelay(RelayConfig{})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(r)
	t.Cleanup(func() { _ = r.Close(); srv.Close() })
	url = "ws" + strings.TrimPrefix(srv.URL, "http") + "/"
	start = func() *Network {
		n, err := New(Config{App: testApp, Network: testNetwork, Keypair: f.b.kp, Roster: f.b.net.cfg.Roster, Limits: DefaultLimits(), Relays: func() []string { return []string{url} }})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close() })
		return n
	}
	return url, start
}

func relayConn(n *Network, url string) *Conn {
	n.relays.mu.Lock()
	defer n.relays.mu.Unlock()
	if e := n.relays.entries[url]; e != nil {
		return e.conn
	}
	return nil
}

func waitFor(t testing.TB, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRelayReplacedNodeBacksOff(t *testing.T) {
	// Parallel: it spends its time waiting out timers.
	t.Parallel()
	url, start := relayReplaceFixture(t)
	first := start()
	waitFor(t, "first Node did not register", func() bool { return relayConn(first, url) != nil })
	second := start()
	waitFor(t, "second Node did not register", func() bool { return relayConn(second, url) != nil })
	held := relayConn(second, url)
	waitFor(t, "first Node was not told it was replaced", func() bool {
		s := first.RelayStatus()[0]
		return !s.Connected && s.LastError == wspath.ErrReplaced.Error()
	})
	// A Node whose session died redials within about a second.
	time.Sleep(3 * time.Second)
	if relayConn(first, url) != nil || relayConn(second, url) != held {
		t.Fatal("the replaced Node redialed and displaced the other")
	}
	if _, _, err := first.acquireRelay(testCtx(t), url); err == nil {
		t.Fatal("a dial through the relay displaced the other Node")
	}
}

func TestRelayNodeReconnectsAfterItsSessionDies(t *testing.T) {
	// Parallel: it spends its time waiting out timers.
	t.Parallel()
	url, start := relayReplaceFixture(t)
	n := start()
	waitFor(t, "Node did not register", func() bool { return relayConn(n, url) != nil })
	old := relayConn(n, url)
	_ = old.Close()
	waitFor(t, "Node did not register again", func() bool {
		c := relayConn(n, url)
		return c != nil && c != old
	})
	time.Sleep(500 * time.Millisecond)
	if s := n.RelayStatus()[0]; !s.Connected {
		t.Fatal("the new registration was displaced", s.LastError)
	}
}

// relayRegister runs a relay handshake as the device of cfg and attaches
// its session, or returns nil if the relay refuses it.
func relayRegister(t *testing.T, r *Relay, cfg Config) *relaySession {
	t.Helper()
	a, b := net.Pipe()
	local, remote := newFramedStream(a), newFramedStream(b)
	t.Cleanup(func() { _ = local.Close(); _ = remote.Close() })
	result := make(chan *relaySession, 1)
	go func() {
		hs, id, peer, err := handshakeAsDialed(testCtx(t), r, remote)
		if err != nil {
			_ = remote.Close()
			result <- nil
			return
		}
		result <- r.attach(remote, hs, id, peer)
	}()
	if _, err := dialRelayHandshake(testCtx(t), local, cfg); err != nil {
		t.Fatal(err)
	}
	s := <-result
	if s != nil {
		t.Cleanup(func() { r.remove(s) })
	}
	return s
}

// Only the Node's own key, or the key that replaced it by a later
// owner-add of the same owner, takes over a Node's registration; another
// owner claiming the same Node, or a key since replaced, is refused and
// leaves it as it was.
func TestRelayRegistrationIsTheNodesCurrentKey(t *testing.T) {
	r := relayTestServer(t, RelayConfig{})
	key := func() Keypair {
		kp, err := GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		return kp
	}
	first, rotated, other := key(), key(), key()
	signer, otherSigner := NewSigner([32]byte{71}), NewSigner([32]byte{72})
	node := NodeID{9}
	roster := networkRoster(t, testNetwork)
	grantTest(t, roster, testSigner, Grant{Kind: GrantOwnerAdd, Signing: signer.Public(), Noise: first.Public, Node: node, Name: "Node"})
	firstCfg := Config{Network: testNetwork, Keypair: first, Roster: networkRoster(t, testNetwork)}
	if _, err := firstCfg.Roster.Apply(roster.Records()); err != nil {
		t.Fatal(err)
	}
	held := relayRegister(t, r, firstCfg)
	if held == nil {
		t.Fatal("the Node did not register")
	}
	registered := func() Key {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.nodes[relayNode{testNetwork, node}].conn.Peer().Key
	}
	// The same key again takes over: the Node restarted.
	if s := relayRegister(t, r, firstCfg); s == nil || registered() != first.Public {
		t.Fatal("the Node's own key did not take over its registration")
	}
	// Another owner, by a roster of its own, claiming the same Node.
	elsewhere := networkRoster(t, testNetwork)
	grantTest(t, elsewhere, testSigner, Grant{Kind: GrantOwnerAdd, Signing: otherSigner.Public(), Noise: other.Public, Node: node, Name: "Other"})
	if s := relayRegister(t, r, Config{Network: testNetwork, Keypair: other, Roster: elsewhere}); s != nil || registered() != first.Public {
		t.Fatal("another owner displaced the Node's registration")
	}
	// The owner's key rotated by a later owner-add: the new key takes over.
	grantTest(t, roster, testSigner, Grant{Kind: GrantOwnerAdd, Signing: signer.Public(), Noise: rotated.Public, Node: node, Name: "Node"})
	if s := relayRegister(t, r, Config{Network: testNetwork, Keypair: rotated, Roster: roster}); s == nil || registered() != rotated.Public {
		t.Fatal("the rotated key did not take over the registration")
	}
	// The replaced key, with the records it had, is refused.
	if s := relayRegister(t, r, firstCfg); s != nil || registered() != rotated.Public {
		t.Fatal("a replaced key took the registration back")
	}
}
