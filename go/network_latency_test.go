package keywire

import (
	"bytes"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
)

func TestOwnersKeepTheBestConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newForwardDevice(t).net
		key := Key{4}
		signer := NewSigner([32]byte{4})
		grantTest(t, n.cfg.Roster, testSigner, Grant{Kind: GrantOwnerAdd, Signing: signer.Public(), Noise: key, Node: NodeID{4}, Name: "Target"})
		peer := Peer{Key: key, Role: RoleOwner, Forwarded: true, Relayed: true}
		relayed, _ := latencyConn(t, n, peer, 10*time.Millisecond, "ws://relay.example/")
		n.track(relayed, false)
		settleLatency(10 * time.Millisecond)
		// A stream on the relay carries on while it drains.
		st, err := relayed.OpenStream(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		peer.Relayed = false
		forwarded, _ := latencyConn(t, n, peer, time.Millisecond, "forwarder")
		n.track(forwarded, false)
		settleLatency(10 * time.Millisecond)
		if n.primary(key) != forwarded || !relayed.sess.GoingAway() || forwarded.sess.GoingAway() {
			t.Fatal("a forwarded connection did not take over from a relayed one")
		}
		if path := n.Path(key); path.Kind != "forwarded" {
			t.Fatalf("path = %+v", path)
		}
		peer.Forwarded = false
		direct, _ := latencyConn(t, n, peer, time.Second, "")
		n.track(direct, false)
		settleLatency(10 * time.Millisecond)
		if n.primary(key) != direct || !forwarded.sess.GoingAway() {
			t.Fatal("a slower direct connection did not take over")
		}
		if forwarded.Err() == nil {
			t.Fatal("an idle connection going away stayed open")
		}
		if _, err := st.Write([]byte{1}); err != nil || relayed.Err() != nil {
			t.Fatalf("draining connection cut its stream: %v, %v", err, relayed.Err())
		}
		st.Reset(CodeCancel)
		settleLatency(10 * time.Millisecond)
		if !errors.Is(relayed.Err(), mux.ErrDrained) {
			t.Fatalf("drained connection ended with %v", relayed.Err())
		}
	})
}

func TestRelayStatusReportsSessionRTT(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		url := "wss://relay.example/"
		n := &Network{
			cfg:    Config{App: testApp, Roster: networkRoster(t, testNetwork), Relays: func() []string { return []string{url} }},
			relays: &relayClient{entries: make(map[string]*relayEntry)},
		}
		c, _ := latencyConn(t, n, Peer{}, 48*time.Millisecond, url)
		c.relay = true
		n.relays.mu.Lock()
		n.relays.entries[url] = &relayEntry{state: RelayState{URL: url, Connected: true}, conn: c, wanted: true}
		n.relays.mu.Unlock()
		settleLatency(48 * time.Millisecond)
		states := n.RelayStatus()
		if len(states) != 1 || states[0].RTT != c.RTT() || states[0].RTT == 0 {
			t.Fatalf("relay states = %+v, RTT = %v", states, c.RTT())
		}
	})
}

func TestDeviceConnectionsAreNotRedundantPaths(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newForwardDevice(t).net
		// Two tabs of one browser: the same device key, each its own client.
		tab := Peer{Key: Key{6}, Role: RoleMember, Forwarded: true}
		first, _ := latencyConn(t, n, tab, time.Millisecond, "forwarder")
		first.dialer = false
		n.track(first, true)
		second, _ := latencyConn(t, n, tab, time.Millisecond, "forwarder")
		second.dialer = false
		n.track(second, true)
		tab.Forwarded = false
		direct, _ := latencyConn(t, n, tab, time.Millisecond, "")
		direct.dialer = false
		n.track(direct, true)
		settleLatency(time.Millisecond)
		if first.sess.GoingAway() || second.sess.GoingAway() {
			t.Fatal("a device connection was retired as a redundant path")
		}
	})
}

func TestBetterConnectionWaitsWhileTooMuchIsGoingAway(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newForwardDevice(t).net
		key := Key{4}
		signer := NewSigner([32]byte{4})
		grantTest(t, n.cfg.Roster, testSigner, Grant{Kind: GrantOwnerAdd, Signing: signer.Public(), Noise: key, Node: NodeID{4}, Name: "Target"})
		busy := func(peer Peer, via string) *Conn {
			c, _ := latencyConn(t, n, peer, time.Millisecond, via)
			n.track(c, false)
			settleLatency(time.Millisecond)
			st, err := c.OpenStream(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { st.Reset(CodeCancel) })
			return c
		}
		relayed := busy(Peer{Key: key, Role: RoleOwner, Forwarded: true, Relayed: true}, "ws://relay.example/")
		forwarded := busy(Peer{Key: key, Role: RoleOwner, Forwarded: true}, "forwarder")
		direct := busy(Peer{Key: key, Role: RoleOwner}, "")
		if !relayed.sess.GoingAway() || !forwarded.sess.GoingAway() || direct.sess.GoingAway() {
			t.Fatal("better connections did not take over")
		}
		// Two busy ones are going away: a better one still would cut one.
		another, _ := latencyConn(t, n, Peer{Key: key, Role: RoleOwner}, time.Millisecond, "")
		another.hash = bytes.Repeat([]byte{0xff}, 32)
		n.track(another, false)
		settleLatency(time.Millisecond)
		if another.Err() == nil || direct.sess.GoingAway() || relayed.Err() != nil || forwarded.Err() != nil {
			t.Fatalf("another %v, direct going away %v, relayed %v, forwarded %v", another.Err(), direct.sess.GoingAway(), relayed.Err(), forwarded.Err())
		}
	})
}
