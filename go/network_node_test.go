package keywire

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func nodeDevices(t *testing.T, count int, exts ...Extension) []*device {
	t.Helper()
	devices := make([]*device, count)
	r := networkRoster(t, testNetwork)
	for i := range devices {
		kp, err := GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		signer := nodeTestSigner(i)
		grantTest(t, r, testSigner, Grant{Kind: GrantOwnerAdd, Signing: signer.Public(), Noise: kp.Public, Node: NodeID{byte(i + 1)}, Name: "Node"})
		n, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: r, Limits: DefaultLimits(), Passive: true, Extensions: exts})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close() })
		devices[i] = &device{kp: kp, net: n}
	}
	return devices
}

func nodeTestSigner(i int) Signer { return NewSigner([32]byte{byte(120 + i)}) }

func serveNodeTest(t *testing.T, d *device) {
	t.Helper()
	server := httptest.NewServer(d.net)
	t.Cleanup(func() { _ = d.net.Close(); server.Close() })
	d.url = "ws" + strings.TrimPrefix(server.URL, "http")
}

func TestNetworkConnExistingDirect(t *testing.T) {
	d := nodeDevices(t, 2)
	first, firstIn := connectForwardTest(t, d[0], d[1])
	second, secondIn := connectForwardTest(t, d[0], d[1])
	// Both ends keep the same one of the two, and the other goes away.
	kept, keptIn := first, firstIn
	if outranks(second, first) {
		kept, keptIn = second, secondIn
	}
	for _, side := range []struct {
		net  *Network
		node NodeID
		conn *Conn
	}{{d[0].net, NodeID{2}, kept}, {d[1].net, NodeID{1}, keptIn}} {
		var got *Conn
		var err error
		waitRoster(t, func() bool { got, err = side.net.conn(testCtx(t), side.node); return got == side.conn })
		if err != nil || got.Peer().Node != side.node {
			t.Fatalf("existing connection = %p, want %p: %v", got, side.conn, err)
		}
	}
	waitRoster(t, func() bool {
		for _, c := range []*Conn{first, firstIn, second, secondIn} {
			if c.sess.GoingAway() == (c == kept || c == keptIn) {
				return false
			}
		}
		return true
	})
	// What went away is not used again: with the kept one gone, there is
	// no connection to use until another is made.
	_ = kept.Close()
	waitForwardClosed(t, kept, keptIn)
	if c := d[0].net.primary(d[1].kp.Public); c != nil {
		t.Fatal("a connection going away was used again")
	}
}

func TestNetworkConnDialsEndpoints(t *testing.T) {
	d := nodeDevices(t, 2)
	serveNodeTest(t, d[1])
	grantTest(t, d[0].net.cfg.Roster, nodeTestSigner(1), Grant{Kind: GrantNode, Name: "Node", Endpoints: []string{"ws://127.0.0.1:1", d[1].url}})
	c, err := d[0].net.conn(testCtx(t), NodeID{2})
	if err != nil {
		t.Fatal(err)
	}
	incoming, err := acceptFrom(testCtx(t), d[1].net, d[0].kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	if c.Peer().Node != (NodeID{2}) || incoming.Peer().Node != (NodeID{1}) || c.Peer().Forwarded {
		t.Fatalf("direct identities: %+v, %+v", c.Peer(), incoming.Peer())
	}
	peerEcho(t, c, incoming)
}

func TestNetworkConnForwardsAndPrefersDirect(t *testing.T) {
	d := nodeDevices(t, 3)
	via, _ := connectForwardTest(t, d[0], d[2])
	connectForwardTest(t, d[2], d[1])
	grantTest(t, d[0].net.cfg.Roster, nodeTestSigner(1), Grant{Kind: GrantNode, Name: "Node", Endpoints: []string{"ws://127.0.0.1:1"}})
	forwarded, err := d[0].net.conn(testCtx(t), NodeID{2})
	if err != nil {
		t.Fatal(err)
	}
	incoming, err := acceptFrom(testCtx(t), d[1].net, d[0].kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	if !forwarded.Peer().Forwarded || !incoming.Peer().Forwarded || forwarded.Peer().Node != (NodeID{2}) || incoming.Peer().Node != (NodeID{1}) {
		t.Fatalf("forwarded identities: %+v, %+v", forwarded.Peer(), incoming.Peer())
	}
	peerEcho(t, forwarded, incoming)
	got, err := d[0].net.conn(testCtx(t), NodeID{2})
	if err != nil || got != forwarded {
		t.Fatalf("existing forwarded connection = %p, want %p: %v", got, forwarded, err)
	}
	if d[0].net.directNode(d[1].kp.Public) != nil {
		t.Fatal("relay selected a forwarded connection")
	}
	direct, directIncoming := connectForwardTest(t, d[0], d[1])
	newer, err := d[0].net.dialVia(testCtx(t), via, d[1].kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	got, err = d[0].net.conn(testCtx(t), NodeID{2})
	if err != nil || got != direct {
		t.Fatalf("preferred direct connection = %p, want %p: %v", got, direct, err)
	}
	waitForwardClosed(t, newer)
	_ = direct.Close()
	waitForwardClosed(t, direct, directIncoming)
	got, err = d[0].net.conn(testCtx(t), NodeID{2})
	if err != nil || got == newer || !got.Peer().Forwarded {
		t.Fatalf("forwarded fallback = %p, %v", got, err)
	}
}

func TestNetworkConnErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		node NodeID
		want error
	}{
		{"unknown", NodeID{99}, ErrNotAdmitted},
		{"self", NodeID{1}, ErrSelf},
		{"conflicted", NodeID{2}, ErrConflictedNode},
		{"unreachable", NodeID{2}, ErrUnreachable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := nodeDevices(t, 2)
			r := d[0].net.cfg.Roster
			grantTest(t, r, nodeTestSigner(1), Grant{Kind: GrantNode, Name: "Offline"})
			if tc.want == ErrConflictedNode {
				grantTest(t, r, testSigner, Grant{Kind: GrantOwnerAdd, Signing: nodeTestSigner(2).Public(), Noise: Key{33}, Node: NodeID{2}, Name: "Conflict"})
			}
			c, err := d[0].net.conn(testCtx(t), tc.node)
			if c != nil || !errors.Is(err, tc.want) {
				t.Fatalf("Conn = %p, %v; want %v", c, err, tc.want)
			}
		})
	}
}

func TestNetworkConnUnreachableWrapsLastError(t *testing.T) {
	d := nodeDevices(t, 3)
	connectForwardTest(t, d[0], d[2])
	grantTest(t, d[0].net.cfg.Roster, nodeTestSigner(1), Grant{Kind: GrantNode, Name: "Offline", Endpoints: []string{"ws://127.0.0.1:1"}})
	_, err := d[0].net.conn(testCtx(t), NodeID{2})
	if !errors.Is(err, ErrUnreachable) || !strings.Contains(err.Error(), "forwarding to "+d[1].kp.Public.String()) {
		t.Fatalf("unreachable lost last forwarding error: %v", err)
	}
}

func TestNetworkConnCancelledContext(t *testing.T) {
	d := nodeDevices(t, 2)
	ctx, cancel := context.WithCancel(testCtx(t))
	cancel()
	if c, err := d[0].net.conn(ctx, NodeID{2}); c != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Conn = %p, %v", c, err)
	}
}

func TestNetworkConnCancelsDial(t *testing.T) {
	d := nodeDevices(t, 2)
	// Endpoints are dialed at once, so a reachable one could connect before
	// the cancellation: every endpoint here is silent.
	entered := make(chan struct{}, 2)
	// An attempt outlives the caller that began it, to its own timeout:
	// the endpoints let go as the test ends, so that closing them does not
	// wait it out.
	stop := make(chan struct{})
	var urls []string
	for range 2 {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case entered <- struct{}{}:
			default:
			}
			select {
			case <-r.Context().Done():
			case <-stop:
			}
		}))
		defer server.Close()
		urls = append(urls, "ws"+strings.TrimPrefix(server.URL, "http"))
	}
	defer close(stop)
	grantTest(t, d[0].net.cfg.Roster, nodeTestSigner(1), Grant{Kind: GrantNode, Name: "Silent", Endpoints: urls})
	ctx, cancel := context.WithCancel(testCtx(t))
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := d[0].net.conn(ctx, NodeID{2}); result <- err }()
	for range 2 {
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal("endpoint attempts did not start")
		}
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation left connection attempts running")
	}
}
