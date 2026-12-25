package keywire

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/wirepb"
)

var relayPairSecret = []byte("0123456789abcdef0123456789abcdef")

// relayInviter is an owner Node with an invite open, registered at r.
func relayInviter(t *testing.T, r *Relay, seed byte, answer func(context.Context) bool) (*inviter, NodeID) {
	t.Helper()
	in := newInviterWith(t, relayPairSecret, DefaultLimits(), answer)
	grantTest(t, in.net.cfg.Roster, testSigner, Grant{Kind: GrantOwnerAdd, Signing: NewSigner([32]byte{seed}).Public(), Noise: in.kp.Public, Name: "Inviter"})
	relayTestConnect(t, r, in.net)
	node := nodeOf(in.net, in.kp.Public)
	if node == (NodeID{}) {
		t.Fatal("inviter has no Node id")
	}
	return in, node
}

// pairerConnect opens a relay session as a device outside the Network.
func pairerConnect(t *testing.T, r *Relay, network NetworkID, hello *wirepb.RelayHello) (*Conn, *relaySession, error) {
	t.Helper()
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	local, remote := newFramedStream(a), newFramedStream(b)
	t.Cleanup(func() { _ = local.Close(); _ = remote.Close() })
	type outcome struct {
		session *relaySession
		err     error
	}
	result := make(chan outcome, 1)
	go func() {
		hs, id, p, err := handshakeAsDialed(testCtx(t), r, remote)
		if err != nil {
			_ = remote.Close()
			result <- outcome{err: err}
			return
		}
		s := r.attach(remote, hs, id, p)
		if s == nil {
			err = ErrBusy
		}
		result <- outcome{s, err}
	}()
	hs, err := dialRelayHello(testCtx(t), local, Config{App: testApp, Keypair: kp}, network, func([]byte) *wirepb.RelayHello { return hello })
	if err != nil {
		t.Fatal(err)
	}
	got := <-result
	if got.err != nil {
		return nil, nil, got.err
	}
	c := newConn(local, hs, Peer{}, true, DefaultLimits(), nil)
	t.Cleanup(func() { _ = c.Close(); r.remove(got.session) })
	return c, got.session, nil
}

func pairHello(node NodeID) *wirepb.RelayHello {
	return &wirepb.RelayHello{PairNode: node[:]}
}

// forwardTo opens a forward through via and returns its status and, after
// OK, the path it carries.
func forwardTo(t *testing.T, via *Conn, node NodeID) (wirepb.ForwardStatus, msgPath) {
	t.Helper()
	status, path, err := tryForward(t, via, node)
	if err != nil {
		t.Fatal(err)
	}
	return status, path
}

// tryForward is forwardTo for a Node that may refuse: a Node that resets
// the stream before the relay has told its status ends the forward too.
func tryForward(t *testing.T, via *Conn, node NodeID) (wirepb.ForwardStatus, msgPath, error) {
	t.Helper()
	st, err := via.openServiceStream(testCtx(t), 2)
	if err != nil {
		return 0, nil, err
	}
	t.Cleanup(func() { st.Reset(CodeCancel) })
	if _, err := st.Write(node[:]); err != nil {
		return 0, nil, err
	}
	var status [1]byte
	if _, err := io.ReadFull(st, status[:]); err != nil {
		return 0, nil, err
	}
	return wirepb.ForwardStatus(status[0]), newFramedStream(st), nil
}

func pairThrough(t *testing.T, path msgPath, remote Key, secret []byte, code func(string)) ([][]byte, error) {
	t.Helper()
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, credentials, err := pairHandshake(ctx, ctx, path, testApp, testNetwork, kp, Signer{}, remote, secret, PairRequest{Kind: PairDevice, Name: "Phone"}, code, time.Second)
	return credentials, err
}

func TestRelayPairsDeviceWithNamedNode(t *testing.T) {
	r := relayTestServer(t, RelayConfig{})
	in, node := relayInviter(t, r, 101, nil)
	via, _, err := pairerConnect(t, r, testNetwork, pairHello(node))
	if err != nil {
		t.Fatal(err)
	}
	status, path := forwardTo(t, via, node)
	if status != wirepb.ForwardStatus_FORWARD_STATUS_OK {
		t.Fatal(status)
	}
	var shown string
	credentials, err := pairThrough(t, path, in.kp.Public, relayPairSecret, func(code string) { shown = code })
	if err != nil {
		t.Fatal(err)
	}
	if len(credentials) == 0 || len(in.paired) != 1 {
		t.Fatal("pairing through the relay did not admit the device")
	}
	if code := <-in.codes; code != shown {
		t.Fatalf("codes differ: %s, %s", code, shown)
	}
	// Approve was asked about an invite pairing that came through a relay.
	if asked := <-in.asked; asked.Method != PairInvite || !asked.Relayed {
		t.Fatalf("Approve asked about %+v", asked)
	}
	c, err := acceptFrom(testCtx(t), in.net, keyPaired(in))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Peer().Relayed || c.Peer().Role != RoleMember {
		t.Fatal("paired device not a relayed member")
	}
}

func keyPaired(in *inviter) Key {
	in.mu.Lock()
	defer in.mu.Unlock()
	for key := range in.paired {
		return key
	}
	return Key{}
}

func TestRelayPairerAdmission(t *testing.T) {
	r := relayTestServer(t, RelayConfig{})
	_, node := relayInviter(t, r, 101, nil)
	other := GenesisNetwork(NewSigner([32]byte{77}).Public())
	for name, tc := range map[string]struct {
		network NetworkID
		hello   *wirepb.RelayHello
	}{
		"unregistered node": {testNetwork, pairHello(NodeID{1})},
		"other network":     {other, pairHello(node)},
		"short node id":     {testNetwork, &wirepb.RelayHello{PairNode: node[:8]}},
		"with records":      {testNetwork, &wirepb.RelayHello{PairNode: node[:], Records: [][]byte{{1}}}},
		"with guest":        {testNetwork, &wirepb.RelayHello{PairNode: node[:], Guest: &wirepb.GuestHello{}}},
		"with invite":       {testNetwork, &wirepb.RelayHello{PairNode: node[:], Invite: &wirepb.Token{}}},
		"with signature":    {testNetwork, &wirepb.RelayHello{PairNode: node[:], InviteSignature: []byte{1}}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := pairerConnect(t, r, tc.network, tc.hello); err == nil {
				t.Fatal("pairer admitted")
			}
		})
	}
}

func TestRelayPairerReachesOnlyPairing(t *testing.T) {
	r := relayTestServer(t, RelayConfig{})
	in, node := relayInviter(t, r, 101, nil)
	_, second := relayInviter(t, r, 102, nil)
	t.Run("another node", func(t *testing.T) {
		via, _, err := pairerConnect(t, r, testNetwork, pairHello(node))
		if err != nil {
			t.Fatal(err)
		}
		if status, _ := forwardTo(t, via, second); status != wirepb.ForwardStatus_FORWARD_STATUS_REFUSED {
			t.Fatal(status)
		}
	})
	t.Run("application stream", func(t *testing.T) {
		via, _, err := pairerConnect(t, r, testNetwork, pairHello(node))
		if err != nil {
			t.Fatal(err)
		}
		st, err := via.OpenStream(testCtx(t))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Read(make([]byte, 1)); err == nil {
			t.Fatal("relay served an application stream")
		}
	})
	t.Run("member handshake", func(t *testing.T) {
		via, _, err := pairerConnect(t, r, testNetwork, pairHello(node))
		if err != nil {
			t.Fatal(err)
		}
		status, path := forwardTo(t, via, node)
		if status != wirepb.ForwardStatus_FORWARD_STATUS_OK {
			t.Fatal(status)
		}
		// Even a member's key gets no member connection on the pairing service.
		member, err := GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		admitKey(t, in.net.cfg.Roster, member.Public)
		if _, err := dialHandshake(testCtx(t), path, testApp, testNetwork, member, in.kp.Public, nil, 0); err == nil {
			t.Fatal("member handshake accepted on the pairing service")
		}
	})
	t.Run("knock", func(t *testing.T) {
		via, _, err := pairerConnect(t, r, testNetwork, pairHello(node))
		if err != nil {
			t.Fatal(err)
		}
		_, path := forwardTo(t, via, node)
		if _, err := pairThrough(t, path, in.kp.Public, nil, nil); err == nil {
			t.Fatal("knock accepted through the relay")
		}
	})
	t.Run("wrong secret", func(t *testing.T) {
		via, _, err := pairerConnect(t, r, testNetwork, pairHello(node))
		if err != nil {
			t.Fatal(err)
		}
		_, path := forwardTo(t, via, node)
		if _, err := pairThrough(t, path, in.kp.Public, bytes.Repeat([]byte{7}, 32), nil); err == nil {
			t.Fatal("wrong secret paired")
		}
		select {
		case <-in.codes:
			t.Fatal("Node asked about a pairing that never proved the secret")
		default:
		}
	})
	if len(in.paired) != 0 {
		t.Fatal("refused attempts paired a device")
	}
}

func TestRelayPairingRefusedByNode(t *testing.T) {
	r := relayTestServer(t, RelayConfig{})
	// The person letting it in typed another code.
	in, node := relayInviter(t, r, 101, func(context.Context) bool { return false })
	via, _, err := pairerConnect(t, r, testNetwork, pairHello(node))
	if err != nil {
		t.Fatal(err)
	}
	_, path := forwardTo(t, via, node)
	if credentials, err := pairThrough(t, path, in.kp.Public, relayPairSecret, nil); err == nil || len(credentials) != 0 {
		t.Fatal("refused pairing admitted")
	}
	if len(in.paired) != 0 {
		t.Fatal("refused pairing admitted")
	}
}

func TestRelayPairerLimits(t *testing.T) {
	t.Run("per node", func(t *testing.T) {
		r := relayTestServer(t, RelayConfig{PairSessionsPerNode: 1})
		_, node := relayInviter(t, r, 101, nil)
		_, second := relayInviter(t, r, 102, nil)
		if _, _, err := pairerConnect(t, r, testNetwork, pairHello(node)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := pairerConnect(t, r, testNetwork, pairHello(node)); !errors.Is(err, ErrBusy) {
			t.Fatal("per-Node pairer limit ignored")
		}
		if _, _, err := pairerConnect(t, r, testNetwork, pairHello(second)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("in all", func(t *testing.T) {
		r := relayTestServer(t, RelayConfig{PairSessions: 1, GuestSessions: 1})
		_, node := relayInviter(t, r, 101, nil)
		_, second := relayInviter(t, r, 102, nil)
		if _, _, err := pairerConnect(t, r, testNetwork, pairHello(node)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := pairerConnect(t, r, testNetwork, pairHello(second)); !errors.Is(err, ErrBusy) {
			t.Fatal("pairer limit ignored")
		}
	})
	t.Run("per minute", func(t *testing.T) {
		r := relayTestServer(t, RelayConfig{PairsPerNodeMinute: 2})
		_, node := relayInviter(t, r, 101, nil)
		for range 2 {
			via, s, err := pairerConnect(t, r, testNetwork, pairHello(node))
			if err != nil {
				t.Fatal(err)
			}
			_ = via.Close()
			r.remove(s)
		}
		if _, _, err := pairerConnect(t, r, testNetwork, pairHello(node)); !errors.Is(err, ErrBusy) {
			t.Fatal("pairing rate ignored")
		}
	})
	t.Run("one forward", func(t *testing.T) {
		r := relayTestServer(t, RelayConfig{})
		_, node := relayInviter(t, r, 101, nil)
		via, _, err := pairerConnect(t, r, testNetwork, pairHello(node))
		if err != nil {
			t.Fatal(err)
		}
		if status, _ := forwardTo(t, via, node); status != wirepb.ForwardStatus_FORWARD_STATUS_OK {
			t.Fatal(status)
		}
		if status, _ := forwardTo(t, via, node); status != wirepb.ForwardStatus_FORWARD_STATUS_BUSY {
			t.Fatal(status)
		}
	})
	t.Run("lifetime", func(t *testing.T) {
		r := relayTestServer(t, RelayConfig{PairLifetime: 20 * time.Millisecond})
		_, node := relayInviter(t, r, 101, nil)
		_, s, err := pairerConnect(t, r, testNetwork, pairHello(node))
		if err != nil {
			t.Fatal(err)
		}
		waitForwardClosed(t, s.conn)
	})
}

// A Node takes at once only the pairings Limits.RelayPairings lets in from
// each relay, and resets the others.
func TestNodeLimitsPairingsFromARelay(t *testing.T) {
	r := relayTestServer(t, RelayConfig{})
	release := make(chan struct{})
	limits := DefaultLimits()
	limits.RelayPairings = 1
	in := newInviterWith(t, relayPairSecret, limits, func(ctx context.Context) bool {
		select {
		case <-release:
		case <-ctx.Done():
		}
		return true
	})
	grantTest(t, in.net.cfg.Roster, testSigner, Grant{Kind: GrantOwnerAdd, Signing: NewSigner([32]byte{101}).Public(), Noise: in.kp.Public, Name: "Inviter"})
	relayTestConnect(t, r, in.net)
	node := nodeOf(in.net, in.kp.Public)
	// pair pairs through the relay; it fails while forwarding when the
	// Node resets the stream before the relay tells its status.
	pair := func() error {
		via, _, err := pairerConnect(t, r, testNetwork, pairHello(node))
		if err != nil {
			t.Fatal(err)
		}
		status, path, err := tryForward(t, via, node)
		if err != nil {
			return err
		}
		if status != wirepb.ForwardStatus_FORWARD_STATUS_OK {
			t.Fatal(status)
		}
		_, err = pairThrough(t, path, in.kp.Public, relayPairSecret, nil)
		return err
	}
	held := make(chan error, 1)
	go func() { held <- pair() }()
	<-in.codes
	// The next is refused at once, not left waiting for an answer.
	beyond := make(chan error, 1)
	go func() { beyond <- pair() }()
	select {
	case err := <-beyond:
		if err == nil {
			t.Fatal("a pairing beyond RelayPairings was taken")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a pairing beyond RelayPairings waited for an answer")
	}
	close(release)
	if err := <-held; err != nil {
		t.Fatalf("the pairing within RelayPairings: %v", err)
	}
}
