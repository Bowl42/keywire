package keywire

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Bowl42/keywire/go/internal/noise"
	"github.com/Bowl42/keywire/go/internal/wirepb"
)

func relayTestServer(t testing.TB, cfg RelayConfig) *Relay {
	t.Helper()
	r, err := NewRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

// relayTestConnect exercises the wire handshake and mux without a TCP listener.
func relayTestConnect(t *testing.T, r *Relay, n *Network, origin ...string) (*Conn, *relaySession) {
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
	hs, err := dialRelayHandshake(testCtx(t), local, n.cfg)
	if err != nil {
		t.Fatal(err)
	}
	session := <-result
	if session == nil {
		t.Fatal("relay refused session")
	}
	var url string
	if len(origin) > 0 {
		url = origin[0]
	}
	c := newConn(local, hs, Peer{}, true, n.cfg.Limits, nil, withOrigin(url, ""))
	c.relay = true
	n.registerRelayIncoming(c)
	t.Cleanup(func() { _ = c.Close(); r.remove(session) })
	return c, session
}

func relayFixture(t *testing.T, cfg RelayConfig) (*Relay, *forwardFixture, *Conn, *relaySession) {
	t.Helper()
	return relayFixtureAt(t, cfg, "")
}

// relayFixtureAt is relayFixture with the carrier's configured origin set
// before the carrier is published.
func relayFixtureAt(t *testing.T, cfg RelayConfig, origin string) (*Relay, *forwardFixture, *Conn, *relaySession) {
	t.Helper()
	f := newForwardFixture(t, nil)
	r := relayTestServer(t, cfg)
	_, s := relayTestConnect(t, r, f.b.net)
	via, _ := relayTestConnect(t, r, f.client.net, origin)
	return r, f, via, s
}

func TestRelayEncryptedEndToEnd(t *testing.T) {
	r, f, via, _ := relayFixture(t, RelayConfig{})
	var mu sync.Mutex
	var copied bytes.Buffer
	r.observe = func(b []byte) { mu.Lock(); defer mu.Unlock(); copied.Write(b) }
	c, err := f.client.net.dialVia(testCtx(t), via, f.b.kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := acceptFrom(testCtx(t), f.b.net, f.client.kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Peer().Relayed || !peer.Peer().Relayed {
		t.Fatal("relay path lost")
	}
	// Both on this host, but through the relay: not end-to-end loopback.
	if c.Loopback() || peer.Loopback() {
		t.Fatal("a relayed connection taken for loopback")
	}
	st, err := c.OpenStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	incoming, err := peer.acceptStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	marker := []byte("synthetic relay plaintext marker")
	if _, err := st.Write(marker); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(marker))
	if _, err := io.ReadFull(incoming, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, marker) {
		t.Fatal("payload changed")
	}
	if _, err := incoming.Write(got); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if bytes.Contains(copied.Bytes(), marker) {
		t.Fatal("relay saw plaintext")
	}
}

func relayStatus(t *testing.T, via *Conn, node NodeID) wirepb.ForwardStatus {
	t.Helper()
	st, err := via.openServiceStream(testCtx(t), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Reset(CodeCancel)
	if _, err := st.Write(node[:]); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(st, b[:]); err != nil {
		t.Fatal(err)
	}
	return wirepb.ForwardStatus(b[0])
}

func TestRelayNetworkIsolationAndMemberRegistration(t *testing.T) {
	r, f, _, _ := relayFixture(t, RelayConfig{})
	// A valid owner of another Network requests the same Node id.
	signer := NewSigner([32]byte{88})
	otherKey, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	otherID := GenesisNetwork(signer.Public())
	roster, err := OpenRoster(otherID, MemoryRosterStore(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	otherNet, err := New(Config{App: testApp, Network: otherID, Keypair: otherKey, Roster: roster, Limits: DefaultLimits()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = otherNet.Close() })
	other := &device{kp: otherKey, net: otherNet}
	grantTest(t, roster, signer, Grant{Kind: GrantOwnerAdd, Signing: signer.Public(), Noise: other.kp.Public, Name: "Other"})
	via, _ := relayTestConnect(t, r, other.net)
	if got := relayStatus(t, via, nodeOf(f.client.net, f.b.kp.Public)); got != wirepb.ForwardStatus_FORWARD_STATUS_UNREACHABLE {
		t.Fatal(got)
	}
	_, member := relayTestConnect(t, r, f.client.net)
	if member.conn.Peer().Node != (NodeID{}) {
		t.Fatal("member registered a Node")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, s := range r.nodes {
		if s == member || key.network == f.client.net.cfg.Network && key.node == (NodeID{}) {
			t.Fatal("member in registry")
		}
	}
}

func TestRelayRegistrationReplaced(t *testing.T) {
	r, f, _, old := relayFixture(t, RelayConfig{Sessions: 2, SessionsPerNetwork: 2})
	_, next := relayTestConnect(t, r, f.b.net)
	waitForwardClosed(t, old.conn)
	r.remove(old)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.nodes[relayNode{f.b.net.cfg.Network, nodeOf(f.b.net, f.b.kp.Public)}] != next {
		t.Fatal("old cleanup removed replacement")
	}
}

func TestRelayForwardLimits(t *testing.T) {
	for _, perNode := range []bool{false, true} {
		t.Run(map[bool]string{false: "session", true: "node"}[perNode], func(t *testing.T) {
			cfg := RelayConfig{}
			if perNode {
				cfg.ForwardsPerNode = 1
			} else {
				cfg.ForwardsPerSession = 1
			}
			r, f, via, _ := relayFixture(t, cfg)
			first, err := f.client.net.dialVia(testCtx(t), via, f.b.kp.Public)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = first.Close() }()
			if perNode {
				via, _ = relayTestConnect(t, r, f.a.net)
			}
			if got := relayStatus(t, via, nodeOf(f.client.net, f.b.kp.Public)); got != wirepb.ForwardStatus_FORWARD_STATUS_BUSY {
				t.Fatal(got)
			}
		})
	}
}

func TestRelayLifetime(t *testing.T) {
	r, f, _, s := relayFixture(t, RelayConfig{MaxLifetime: 10 * time.Millisecond})
	_ = f
	r.wait(s, context.Background())
	r.remove(s)
	waitForwardClosed(t, s.conn)
}

func TestRelayedDeviceForwardedByItsNode(t *testing.T) {
	f := newForwardFixture(t, nil)
	// The device reaches its Node only through the relay: a relayed
	// connection beside the fixture's direct one is retired at once, as
	// path selection requires, and carries no forward.
	_ = f.via.Close()
	<-f.requester.Done()
	r := relayTestServer(t, RelayConfig{})
	relayTestConnect(t, r, f.a.net)
	carrier, _ := relayTestConnect(t, r, f.client.net)
	toA, err := f.client.net.dialVia(testCtx(t), carrier, f.a.kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acceptFrom(testCtx(t), f.a.net, f.client.kp.Public); err != nil {
		t.Fatal(err)
	}
	toB, err := f.client.net.dialVia(testCtx(t), toA, f.b.kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acceptFrom(testCtx(t), f.b.net, f.client.kp.Public); err != nil {
		t.Fatal(err)
	}
	// What the Node forwarded goes no further.
	_, err = f.client.net.dialVia(testCtx(t), toB, f.a.kp.Public)
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("forwarded requester: %v", err)
	}
}

// handshakeAsDialed runs r's handshake as for a URL naming the Network the
// dial's first message names, as a well-behaved dialer's URL does.
func handshakeAsDialed(ctx context.Context, r *Relay, path msgPath) (*noise.Handshake, NetworkID, Peer, error) {
	first, err := path.ReadInto(ctx, nil)
	if err != nil {
		return nil, NetworkID{}, Peer{}, err
	}
	var url NetworkID
	if len(first) >= relayHeaderSize {
		copy(url[:], first[headerSize:relayHeaderSize])
	}
	return r.handshake(ctx, &replayPath{msgPath: path, first: first}, url)
}

// replayPath reads first again before the rest of its path.
type replayPath struct {
	msgPath
	first []byte
}

func (p *replayPath) ReadInto(ctx context.Context, buf []byte) ([]byte, error) {
	if first := p.first; first != nil {
		p.first = nil
		return first, nil
	}
	return p.msgPath.ReadInto(ctx, buf)
}

// A dial whose first message names another Network than its URL gets no
// reply, not even the relay's first handshake message.
func TestRelayAnswersNothingToAnotherNetwork(t *testing.T) {
	r := relayTestServer(t, RelayConfig{})
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	local, remote := newFramedStream(a), newFramedStream(b)
	t.Cleanup(func() { _ = local.Close(); _ = remote.Close() })
	result := make(chan error, 1)
	go func() {
		_, _, _, err := r.handshake(testCtx(t), remote, NetworkID{1})
		_ = remote.Close()
		result <- err
	}()
	_, err = dialRelayHello(testCtx(t), local, Config{App: testApp, Keypair: kp}, testNetwork, func([]byte) *wirepb.RelayHello { return &wirepb.RelayHello{} })
	if err == nil || <-result == nil {
		t.Fatal("relay answered a dial naming another Network")
	}
}
