package keywire

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func peerTestNetwork(t *testing.T, cfg Config) (*Network, string) {
	t.Helper()
	n, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(n)
	t.Cleanup(func() { _ = n.Close(); server.Close() })
	return n, "ws" + strings.TrimPrefix(server.URL, "http")
}

func TestPeerDialerForwardingSyncAndRedial(t *testing.T) {
	// Parallel: it spends its time waiting out timers.
	t.Parallel()
	aKey, _ := GenerateKeypair()
	bKey, _ := GenerateKeypair()
	bSigner := NewSigner([32]byte{74})
	aRoster := openTestRoster(t, testNetwork, MemoryRosterStore())
	grantTest(t, aRoster, testSigner, Grant{Kind: GrantOwnerAdd, Signing: testSigner.Public(), Noise: aKey.Public, Name: "A"})
	grantTest(t, aRoster, testSigner, Grant{Kind: GrantOwnerAdd, Signing: bSigner.Public(), Noise: bKey.Public, Name: "B"})
	a, aURL := peerTestNetwork(t, Config{App: testApp, Network: testNetwork, Keypair: aKey, Signer: testSigner, Roster: aRoster, Limits: DefaultLimits()})
	grantTest(t, aRoster, testSigner, Grant{Kind: GrantNode, Name: "A", Endpoints: []string{aURL}})
	bRoster := openTestRoster(t, testNetwork, MemoryRosterStore())
	if _, err := bRoster.Apply(aRoster.Records()); err != nil {
		t.Fatal(err)
	}
	b, bURL := peerTestNetwork(t, Config{App: testApp, Network: testNetwork, Keypair: bKey, Signer: bSigner, Roster: bRoster, Limits: DefaultLimits()})
	ab, err := a.acceptConn(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if ab.Peer().Key != bKey.Public || ab.Peer().Role != RoleOwner {
		t.Fatalf("automatic peer: %+v", ab.Peer())
	}
	waitRoster(t, func() bool { return b.directNode(aKey.Public) != nil })
	ba := b.directNode(aKey.Public)
	// Each direction must carry new records, including over the dialed side.
	grantTest(t, aRoster, testSigner, Grant{Kind: GrantMember, Noise: Key{75}, Name: "A member", Expires: rosterNow.Add(time.Hour)})
	grantTest(t, bRoster, bSigner, Grant{Kind: GrantMember, Noise: Key{76}, Name: "B member", Expires: rosterNow.Add(time.Hour)})
	waitRoster(t, func() bool {
		_, _, atA := aRoster.Admit(Key{76})
		_, _, atB := bRoster.Admit(Key{75})
		return atA && atB
	})
	for _, direction := range []struct {
		from, to *Network
		url      string
	}{{a, b, aURL}, {b, a, bURL}} {
		memberKey, _ := GenerateKeypair()
		grantTest(t, aRoster, testSigner, Grant{Kind: GrantMember, Noise: memberKey.Public, Name: "Device", Expires: rosterNow.Add(time.Hour)})
		// Give the member credentials; the receiving Nodes learn any missing grant
		// through the handshake or their direct roster sync connection.
		memberRoster := openTestRoster(t, testNetwork, MemoryRosterStore())
		if _, err := memberRoster.Apply(aRoster.Records()); err != nil {
			t.Fatal(err)
		}
		// Passive, so that it reaches direction.to only through the Node.
		member, _ := peerTestNetwork(t, Config{App: testApp, Network: testNetwork, Keypair: memberKey, Roster: memberRoster, Limits: DefaultLimits(), Passive: true})
		via, err := member.dial(testCtx(t), direction.url, direction.from.cfg.Keypair.Public)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := acceptFrom(testCtx(t), direction.from, memberKey.Public); err != nil {
			t.Fatal(err)
		}
		forwarded, err := member.dialVia(testCtx(t), via, direction.to.cfg.Keypair.Public)
		if err != nil {
			t.Fatal(err)
		}
		incoming, err := acceptFrom(testCtx(t), direction.to, memberKey.Public)
		if err != nil {
			t.Fatal(err)
		}
		if incoming.Peer().Key != memberKey.Public || !incoming.Peer().Forwarded {
			t.Fatalf("forwarded identity: %+v", incoming.Peer())
		}
		peerEcho(t, forwarded, incoming)
		_ = forwarded.Close()
	}
	_ = ab.Close()
	replacement, err := acceptFrom(testCtx(t), a, bKey.Public)
	if err != nil {
		t.Fatal(err)
	}
	if replacement == ab || replacement.Peer().Key != bKey.Public {
		t.Fatal("peer did not reconnect")
	}
	waitRoster(t, func() bool { c := b.directNode(aKey.Public); return c != nil && c != ba })
}

func peerEcho(t *testing.T, from, to *Conn) {
	t.Helper()
	st, err := from.OpenStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	incoming, err := to.acceptStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	echoed := make(chan error, 1)
	go func() { _, err := io.Copy(incoming, incoming); _ = incoming.CloseWrite(); echoed <- err }()
	const payload = "synthetic peer forwarding payload"
	if _, err := io.WriteString(st, payload); err != nil {
		t.Fatal(err)
	}
	_ = st.CloseWrite()
	got, err := io.ReadAll(st)
	if err != nil || string(got) != payload {
		t.Fatalf("echo = %q, %v", got, err)
	}
	if err := <-echoed; err != nil {
		t.Fatal(err)
	}
}

func TestDirectNodeKeepsOneConnection(t *testing.T) {
	f := newForwardFixture(t, nil)
	second, secondIn := connectForwardTest(t, f.b, f.a)
	kept, keptIn := f.ba, f.ab
	if outranks(second, f.ba) {
		kept, keptIn = second, secondIn
	}
	waitRoster(t, func() bool {
		return f.b.net.directNode(f.a.kp.Public) == kept && f.a.net.directNode(f.b.kp.Public) == keptIn
	})
}

func TestPeerDialerCloseCancelsAttempt(t *testing.T) {
	entered := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-r.Context().Done()
	}))
	defer server.Close()
	key, _ := GenerateKeypair()
	roster := networkRoster(t, testNetwork)
	grantTest(t, roster, testSigner, Grant{Kind: GrantNode, Name: "Peer", Endpoints: []string{"ws" + strings.TrimPrefix(server.URL, "http")}})
	n, err := New(Config{App: testApp, Network: testNetwork, Keypair: key, Roster: roster, Limits: DefaultLimits()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n.Close() }()
	select {
	case <-entered:
	case <-testCtx(t).Done():
		t.Fatal("dial did not start")
	}
	closed := make(chan struct{})
	go func() { _ = n.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("close left dial goroutine behind")
	}
	select {
	case <-n.peers.done:
	default:
		t.Fatal("scheduler still running")
	}
}

func TestPeerDialerUnlessPassive(t *testing.T) {
	for _, passive := range []bool{false, true} {
		n, err := New(Config{App: testApp, Network: testNetwork, Keypair: guestKey(1), Roster: networkRoster(t, testNetwork), Limits: DefaultLimits(), Passive: passive})
		if err != nil {
			t.Fatal(err)
		}
		if (n.peers != nil) == passive {
			t.Fatalf("passive %v: peer dialer running %v", passive, n.peers != nil)
		}
		_ = n.Close()
	}
}

// noRTC stands in for peer-to-peer dialing in tests of other paths. A real
// one opens sockets, which a synctest bubble cannot wait out, and whether a
// round tries it depends on how the random keys compare.
func noRTC(context.Context, *Conn) (*Conn, error) {
	return nil, errors.New("synthetic: no peer-to-peer path")
}
