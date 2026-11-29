package keywire

import (
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// fakeDiscovery records what a Relay tells a RelayService.
type fakeDiscovery struct {
	mu         sync.Mutex
	registered []*RelaySession
	ended      []*RelaySession
	listings   chan *RelaySession
}

func (f *fakeDiscovery) Registered(s *RelaySession) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.registered = append(f.registered, s)
}
func (f *fakeDiscovery) Ended(s *RelaySession) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ended = append(f.ended, s)
}
func (f *fakeDiscovery) Serve(s *RelaySession, st *Stream) {
	f.listings <- s
	_, _ = st.Write([]byte("ok"))
	_ = st.Close()
}

func openDiscovery(t *testing.T, c *Conn) error {
	t.Helper()
	st, err := c.openServiceStream(testCtx(t), DiscoveryService)
	if err != nil {
		return err
	}
	defer st.Reset(CodeCancel)
	if _, err := st.Write([]byte{0}); err != nil {
		return err
	}
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = io.ReadAll(st)
	return err
}

func refused(err error) bool {
	var reset *ResetError
	return errors.As(err, &reset) && reset.Code == 1
}

// A relay without discovery refuses service 6 as unserved, and keeps no
// discovery state for its sessions.
func TestRelayWithoutDiscoveryRefusesService6(t *testing.T) {
	r := relayTestServer(t, RelayConfig{})
	f := newForwardFixture(t, nil)
	c, session := relayTestConnect(t, r, f.a.net)
	if session.registered != nil {
		t.Fatal("a relay without discovery made a discovery session")
	}
	if err := openDiscovery(t, c); !refused(err) {
		t.Fatalf("service 6 at a relay without discovery: %v", err)
	}
}

// Only an owner registering its Node reaches the module; a member's
// session is refused service 6, and the module learns of each owner
// session's start and end, with its credentials.
func TestRelayServiceServesOwnerSessionsOnly(t *testing.T) {
	d := &fakeDiscovery{listings: make(chan *RelaySession, 1)}
	r := relayTestServer(t, RelayConfig{Services: map[byte]RelayService{DiscoveryService: d}})
	f := newForwardFixture(t, nil)
	member, _ := relayTestConnect(t, r, f.client.net)
	if err := openDiscovery(t, member); !refused(err) {
		t.Fatalf("a member's service 6: %v", err)
	}
	owner, session := relayTestConnect(t, r, f.a.net)
	if err := openDiscovery(t, owner); err != nil {
		t.Fatal(err)
	}
	got := <-d.listings
	if got != session.registered || got.Key != f.a.kp.Public || got.Node == (NodeID{}) || got.Network != testNetwork {
		t.Fatalf("listing from %+v", got)
	}
	if creds := got.Credentials(); len(creds) == 0 {
		t.Fatal("no credentials")
	} else {
		creds[0][0] ^= 1
		if got.Credentials()[0][0] == creds[0][0] {
			t.Fatal("Credentials shares its records")
		}
	}
	d.mu.Lock()
	if len(d.registered) != 1 || d.registered[0] != got {
		t.Fatalf("registered %v", d.registered)
	}
	d.mu.Unlock()
	r.remove(session)
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.ended) != 1 || d.ended[0] != got {
		t.Fatalf("ended %v", d.ended)
	}
}

// A guest's session is refused service 6 too.
func TestRelayServiceRefusesGuests(t *testing.T) {
	d := &fakeDiscovery{listings: make(chan *RelaySession, 1)}
	r := relayTestServer(t, RelayConfig{Services: map[byte]RelayService{DiscoveryService: d}})
	f := newGuestFixture(t, time.Now())
	c, session, err := guestRelayConnect(t, r, f, guestRelayHello(t, f, false))
	if err != nil {
		t.Fatal(err)
	}
	if session.registered != nil {
		t.Fatal("a guest's session reached the discovery module")
	}
	if err := openDiscovery(t, c); !refused(err) {
		t.Fatalf("a guest's service 6: %v", err)
	}
}

// Services are only those a Node opens to a relay, and none is nil.
func TestRelayServicesChecked(t *testing.T) {
	d := &fakeDiscovery{}
	for _, svc := range []map[byte]RelayService{{2: d}, {16: d}, {0: d}, {DiscoveryService: nil}} {
		if _, err := NewRelay(RelayConfig{Services: svc}); err == nil {
			t.Errorf("services %v taken", svc)
		}
	}
	// The Relay keeps its own copy of the map.
	services := map[byte]RelayService{DiscoveryService: d}
	r := relayTestServer(t, RelayConfig{Services: services})
	delete(services, DiscoveryService)
	if r.cfg.Services[DiscoveryService] == nil {
		t.Fatal("the Relay shares the caller's map")
	}
}

// gatedDiscovery holds Registered until release is closed, and answers
// each stream with whether Registered had returned when Serve began.
type gatedDiscovery struct {
	release chan struct{}
	serving chan struct{}
	done    chan struct{}
}

func (g *gatedDiscovery) Registered(*RelaySession) {
	<-g.release
	close(g.done)
}
func (g *gatedDiscovery) Ended(*RelaySession) {}
func (g *gatedDiscovery) Serve(_ *RelaySession, st *Stream) {
	close(g.serving)
	answer := "unregistered"
	select {
	case <-g.done:
		answer = "ok"
	default:
	}
	_, _ = st.Write([]byte(answer))
	_ = st.Close()
}

// A Node may open a service as soon as its handshake ends, while the relay
// is still telling its services of the session: the stream is served only
// once every service has been told.
func TestRelayServesAfterRegistered(t *testing.T) {
	g := &gatedDiscovery{release: make(chan struct{}), serving: make(chan struct{}), done: make(chan struct{})}
	r := relayTestServer(t, RelayConfig{Services: map[byte]RelayService{DiscoveryService: g}})
	f := newForwardFixture(t, nil)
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
	hs, err := dialRelayHandshake(testCtx(t), local, f.a.net.cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := newConn(local, hs, Peer{}, true, f.a.net.cfg.Limits, nil)
	t.Cleanup(func() { _ = c.Close() })
	st, err := c.openServiceStream(testCtx(t), DiscoveryService)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Reset(CodeCancel)
	if _, err := st.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	// Serving before Registered returns would begin here; a relay that
	// waits leaves this to the timer, which bounds only how long the test
	// looks.
	select {
	case <-g.serving:
	case <-time.After(200 * time.Millisecond):
	}
	close(g.release)
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(st)
	if err != nil || string(got) != "ok" {
		t.Fatalf("served %q, %v: want the service told of the session first", got, err)
	}
	if s := <-result; s == nil {
		t.Fatal("relay refused session")
	} else {
		t.Cleanup(func() { r.remove(s) })
	}
}
