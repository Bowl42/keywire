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

	"github.com/openvandra/keywire/go/internal/mux"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

type forwardFixture struct {
	a, b, client           *device
	via, ab, ba, requester *Conn
}

func newForwardFixture(t *testing.T, observe func([]byte), targetLimits ...func(*Limits)) *forwardFixture {
	t.Helper()
	f := &forwardFixture{a: newForwardDevice(t), b: newForwardDevice(t, targetLimits...), client: newForwardDevice(t)}
	f.a.net.forward.observe = observe
	r := f.a.net.cfg.Roster
	for i, d := range []*device{f.a, f.b} {
		signer := NewSigner([32]byte{byte(101 + i)})
		grantTest(t, r, testSigner, Grant{Kind: GrantOwnerAdd, Signing: signer.Public(), Noise: d.kp.Public, Name: "Node"})
	}
	admitKey(t, r, f.client.kp.Public)
	for _, d := range []*device{f.b, f.client} {
		if _, err := d.net.cfg.Roster.Apply(r.Records()); err != nil {
			t.Fatal(err)
		}
	}
	f.ba, f.ab = connectForwardTest(t, f.b, f.a)
	f.via, f.requester = connectForwardTest(t, f.client, f.a)
	return f
}

func newForwardDevice(t *testing.T, mods ...func(*Limits)) *device {
	t.Helper()
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	limits := DefaultLimits()
	for _, mod := range mods {
		mod(&limits)
	}
	// Passive: these tests make each connection themselves.
	n, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: networkRoster(t, testNetwork), Limits: limits, Passive: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	return &device{kp: kp, net: n}
}

func connectForwardTest(t *testing.T, from, to *device) (*Conn, *Conn) {
	t.Helper()
	a, b := net.Pipe()
	local, remote := newFramedStream(a), newFramedStream(b)
	t.Cleanup(func() { _ = local.Close(); _ = remote.Close() })
	ctx := testCtx(t)
	accepted := make(chan *Conn, 1)
	go func() {
		hs, peer, err := acceptHandshake(ctx, ctx, remote, to.net.cfg, false)
		if err != nil {
			_ = remote.Close()
			accepted <- nil
			return
		}
		accepted <- to.net.track(newConn(remote, hs, peer, false, to.net.cfg.Limits, to.net.cfg.Roster), true)
	}()
	hs, err := dialHandshake(ctx, local, testApp, testNetwork, from.kp, to.kp.Public, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	c := from.net.track(newConn(local, hs, from.net.cfg.Roster.peer(to.kp.Public), true, from.net.cfg.Limits, from.net.cfg.Roster), false)
	peer := <-accepted
	if peer == nil {
		t.Fatal("direct handshake failed")
	}
	return c, peer
}

func (f *forwardFixture) dial(t *testing.T) (*Conn, *Conn) {
	t.Helper()
	c, err := f.client.net.dialVia(testCtx(t), f.via, f.b.kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := acceptFrom(testCtx(t), f.b.net, f.client.kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	return c, peer
}

func waitForwardClosed(t *testing.T, conns ...*Conn) {
	t.Helper()
	ctx := testCtx(t)
	for _, c := range conns {
		select {
		case <-c.Done():
		case <-ctx.Done():
			t.Fatal("forwarded connection remained open")
		}
	}
}

func TestForwardEchoEncrypted(t *testing.T) {
	var mu sync.Mutex
	var copied bytes.Buffer
	f := newForwardFixture(t, func(b []byte) {
		mu.Lock()
		defer mu.Unlock()
		copied.Write(b)
	})
	c, peer := f.dial(t)
	if !c.Peer().Forwarded || !peer.Peer().Forwarded || peer.Peer().Key != f.client.kp.Public || peer.Peer().Role != RoleMember || peer.Peer().Node != (NodeID{}) || c.Peer().Node != nodeOf(f.client.net, f.b.kp.Public) {
		t.Fatal("forwarded identity was lost")
	}
	ctx := testCtx(t)
	st, err := c.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	incoming, err := peer.acceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	marker := []byte("distinctive end-to-end forwarding plaintext marker")
	payload := bytes.Repeat(marker, 10000)
	written := make(chan error, 1)
	echoed := make(chan error, 1)
	go func() {
		_, err := io.Copy(incoming, incoming)
		_ = incoming.CloseWrite()
		echoed <- err
	}()
	go func() {
		_, err := st.Write(payload)
		_ = st.CloseWrite()
		written <- err
	}()
	got, err := io.ReadAll(st)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("echo length=%d: %v", len(got), err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	if err := <-echoed; err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if copied.Len() < len(payload) || bytes.Contains(copied.Bytes(), marker) {
		t.Fatal("forwarder observed plaintext or did not observe the pipe")
	}
}

func TestForwardTargetStatuses(t *testing.T) {
	f := newForwardFixture(t, nil)
	offline := Key{77}
	grantTest(t, f.a.net.cfg.Roster, testSigner, Grant{Kind: GrantOwnerAdd, Signing: NewSigner([32]byte{103}).Public(), Noise: offline, Name: "Offline"})
	// The client names the target by the id its own roster has for it.
	if _, err := f.client.net.cfg.Roster.Apply(f.a.net.cfg.Roster.Records()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		key  Key
		want error
	}{
		{f.client.kp.Public, ErrNotAdmitted},
		{f.a.kp.Public, ErrNotAdmitted},
		{offline, ErrUnreachable},
	} {
		_, err := f.client.net.dialVia(testCtx(t), f.via, tc.key)
		if !errors.Is(err, tc.want) {
			t.Fatalf("target %s: %v", tc.key, err)
		}
	}
}

func TestForwardRefusesAKeyItDoesNotAdmit(t *testing.T) {
	f := newForwardFixture(t, nil)
	rawForward(t, f.via, Key{1, 2, 3}, wirepb.ForwardStatus_FORWARD_STATUS_NOT_ADMITTED)
}

func TestForwardHopLimit(t *testing.T) {
	f := newForwardFixture(t, nil)
	c, _ := f.dial(t)
	_, err := f.client.net.dialVia(testCtx(t), c, f.a.kp.Public)
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("forwarded requester: %v", err)
	}
}

func TestForwardLifetimes(t *testing.T) {
	for _, end := range []string{"requester", "carrier", "network", "revocation", "stream"} {
		t.Run(end, func(t *testing.T) {
			f := newForwardFixture(t, nil)
			c, peer := f.dial(t)
			switch end {
			case "requester":
				_ = f.via.Close()
			case "carrier":
				_ = f.ba.Close()
			case "network":
				_ = f.a.net.Close()
			case "revocation":
				grantTest(t, f.a.net.cfg.Roster, testSigner, Grant{Kind: GrantRevoke, Noise: f.client.kp.Public})
				waitForwardClosed(t, f.requester)
			case "stream":
				_ = c.Close()
			}
			waitForwardClosed(t, c, peer)
			waitForwardIdle(t, f.a.net)
		})
	}
}

func rawForward(t *testing.T, via *Conn, target Key, want wirepb.ForwardStatus) *mux.Stream {
	t.Helper()
	st, err := via.openServiceStream(testCtx(t), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Reset(CodeCancel) })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { st.Reset(CodeCancel) })
	defer stop()
	if _, err := st.Write(target[:]); err != nil {
		t.Fatal(err)
	}
	var status [1]byte
	if _, err := io.ReadFull(st, status[:]); err != nil || status[0] != byte(want) {
		t.Fatalf("forward status %d, want %s: %v", status[0], want, err)
	}
	return st
}
