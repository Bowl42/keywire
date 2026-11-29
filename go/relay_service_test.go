package keywire

import (
	"errors"
	"io"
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
