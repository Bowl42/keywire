package keywire

import (
	"context"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/noise"
	"github.com/openvandra/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/proto"
)

type handshakeResult struct {
	hs   *noise.Handshake
	peer Peer
	err  error
}

func responderPath(t *testing.T, cfg Config) (msgPath, msgPath, <-chan handshakeResult) {
	t.Helper()
	a, b := net.Pipe()
	dial, accept := newFramedStream(a), newFramedStream(b)
	t.Cleanup(func() { _ = dial.Close(); _ = accept.Close() })
	result := make(chan handshakeResult, 1)
	go func() {
		hs, peer, err := acceptHandshake(t.Context(), t.Context(), accept, cfg, false)
		if err != nil {
			_ = accept.Close()
		}
		result <- handshakeResult{hs, peer, err}
	}()
	return dial, accept, result
}

func credentialPayload(t *testing.T, records [][]byte) []byte {
	t.Helper()
	payload, err := proto.Marshal(&wirepb.Credentials{Records: records})
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func TestIKRosterCredentials(t *testing.T) {
	second := NewSigner([32]byte{43})
	client, _ := GenerateKeypair()
	server, _ := GenerateKeypair()
	source := networkRoster(t, testNetwork)
	grantTest(t, source, testSigner, Grant{Kind: GrantOwnerAdd, Signing: second.Public(), Noise: Key{43}, Name: "Second node"})
	grantTest(t, source, second, Grant{Kind: GrantMember, Noise: client.Public, Name: "Phone", Expires: time.Now().Add(time.Hour)})
	valid := source.Credentials(client.Public)
	forged := copyRecords(valid)
	forged[0][33] ^= 1
	foreign := openTestRoster(t, GenesisNetwork(second.Public()), MemoryRosterStore())
	grantTest(t, foreign, second, Grant{Kind: GrantOwnerAdd, Signing: second.Public(), Noise: Key{43}, Name: "Other network"})
	grantTest(t, foreign, second, Grant{Kind: GrantMember, Noise: client.Public, Name: "Phone", Expires: rosterNow.Add(time.Hour)})
	oversized := make([][]byte, 17)
	for i := range oversized {
		oversized[i] = valid[i%len(valid)]
	}
	for _, tc := range []struct {
		name        string
		payload     []byte
		known, want bool
	}{
		{name: "unknown empty"},
		{name: "known empty", known: true, want: true},
		{name: "new owner chain", payload: credentialPayload(t, valid), want: true},
		{name: "forged", payload: credentialPayload(t, forged)},
		{name: "other network", payload: credentialPayload(t, foreign.Credentials(client.Public))},
		{name: "seventeen records", payload: credentialPayload(t, oversized)},
		{name: "malformed", payload: []byte{0xff}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := MemoryRosterStore()
			r, err := OpenRoster(testNetwork, store, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			if tc.known {
				admit := networkRoster(t, testNetwork, client.Public)
				if _, err := r.Apply(admit.Records()); err != nil {
					t.Fatal(err)
				}
			}
			cfg := Config{App: testApp, Network: testNetwork, Keypair: server, Roster: r, Limits: DefaultLimits()}
			path, _, result := responderPath(t, cfg)
			_, err = dialIK(testCtx(t), path, testApp, testNetwork, client, server.Public, tc.payload, 0)
			got := <-result
			if tc.want {
				if err != nil || got.err != nil || got.peer.Role != RoleMember || got.peer.Name != "Phone" {
					t.Fatalf("admission: %+v, %v", got, err)
				}
				saved, _ := store.Load()
				restored := networkRoster(t, testNetwork)
				if _, err := restored.Apply(saved); err != nil {
					t.Fatal(err)
				}
				if _, _, ok := restored.Admit(client.Public); !ok {
					t.Fatal("credentials not persisted")
				}
			} else if err == nil || got.err == nil {
				t.Fatal("unadmitted peer received reply")
			}
		})
	}
}

func TestRosterRevokesAcceptedConnections(t *testing.T) {
	for _, beforeTrack := range []bool{false, true} {
		t.Run(map[bool]string{false: "live", true: "registration race"}[beforeTrack], func(t *testing.T) {
			server, _ := GenerateKeypair()
			client, _ := GenerateKeypair()
			r := networkRoster(t, testNetwork, client.Public)
			n, err := New(Config{App: testApp, Network: testNetwork, Keypair: server, Roster: r, Limits: DefaultLimits()})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = n.Close() })
			path, acceptedPath, result := responderPath(t, n.cfg)
			hs, err := dialHandshake(testCtx(t), path, testApp, testNetwork, client, server.Public, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			got := <-result
			dial := newConn(path, hs, Peer{Key: server.Public}, true, DefaultLimits(), nil)
			accepted := newConn(acceptedPath, got.hs, got.peer, false, DefaultLimits(), r)
			t.Cleanup(func() { _ = dial.Close(); _ = accepted.Close() })
			if !beforeTrack {
				n.track(accepted, true)
			}
			grantTest(t, r, testSigner, Grant{Kind: GrantRevoke, Noise: client.Public})
			if beforeTrack {
				n.track(accepted, true)
			}
			select {
			case <-accepted.Done():
			case <-testCtx(t).Done():
				t.Fatal("revoked accepted connection still live")
			}
		})
	}
}

func TestRosterChangeClosesDialedConnections(t *testing.T) {
	pair := func() (*Conn, *Conn) {
		a, b := net.Pipe()
		return connPaths(t, testCtx(t), newFramedStream(a), newFramedStream(b))
	}
	revoked, revokedRemote := pair()
	kept, keptRemote := pair()
	joining, joiningRemote := pair()
	r := networkRoster(t, testNetwork, revoked.Peer().Key, kept.Peer().Key)
	n, err := New(Config{App: testApp, Network: testNetwork, Keypair: guestKey(1), Roster: r, Limits: DefaultLimits()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n.Close() }()
	for _, conn := range []*Conn{revoked, kept, joining} {
		conn.peer.Role, conn.peer.Name, _ = r.Admit(conn.Peer().Key)
		conn.sync = newRosterSync(r)
		conn.registerService(1, conn.sync.serve)
		n.track(conn, false)
	}
	grantTest(t, r, testSigner, Grant{Kind: GrantRevoke, Noise: revoked.Peer().Key})
	for _, c := range []*Conn{revoked, revokedRemote} {
		select {
		case <-c.Done():
		case <-testCtx(t).Done():
			t.Fatal("roster change kept a dialed connection to a revoked peer")
		}
	}
	// A peer the roster never admitted, like a Node being joined, stays.
	for _, c := range []*Conn{kept, keptRemote, joining, joiningRemote} {
		select {
		case <-c.Done():
			t.Fatal("roster change closed a dialed connection it should keep")
		default:
		}
	}
}

func TestRosterWatchLifecycle(t *testing.T) {
	r := networkRoster(t, testNetwork)
	var calls int
	stop, err := r.Watch(func() { calls++; _ = r.Records() })
	if err != nil {
		t.Fatal(err)
	}
	admitKey(t, r, Key{3})
	stop()
	admitKey(t, r, Key{4})
	if calls != 1 {
		t.Fatalf("watch calls: %d", calls)
	}
	n, err := New(Config{App: testApp, Network: testNetwork, Keypair: guestKey(1), Roster: r, Limits: DefaultLimits()})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if len(r.watchers) != 0 {
		t.Fatal("network retained watcher")
	}
}

func TestIKPersistenceFailureRefuses(t *testing.T) {
	source := networkRoster(t, testNetwork)
	client, _ := GenerateKeypair()
	server, _ := GenerateKeypair()
	admitKey(t, source, client.Public)
	store := &failingRosterStore{RosterStore: MemoryRosterStore(), err: context.Canceled}
	r, err := OpenRoster(testNetwork, store, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	path, _, result := responderPath(t, Config{App: testApp, Network: testNetwork, Keypair: server, Roster: r, Limits: DefaultLimits()})
	_, err = dialIK(testCtx(t), path, testApp, testNetwork, client, server.Public, credentialPayload(t, source.Credentials(client.Public)), 0)
	if got := <-result; err == nil || got.err == nil || !reflect.DeepEqual(r.Records(), [][]byte{}) {
		t.Fatal("failed credential save admitted client")
	}
}

func TestNetworkRequiresRosterAndPairingSigner(t *testing.T) {
	r := networkRoster(t, testNetwork)
	for _, cfg := range []Config{
		{},
		{App: testApp, Roster: r, Invites: func() []Invite { return oneInvite(pairSecret) }, Approve: func(context.Context, Pairing) Approval { return Approval{Allow: true} }},
		{App: testApp, Roster: r, Approve: func(context.Context, Pairing) Approval { return Approval{Allow: true} }},
		{App: testApp, Roster: r, Invites: func() []Invite { return oneInvite(pairSecret) }, Signer: testSigner},
	} {
		if n, err := New(cfg); err == nil {
			_ = n.Close()
			t.Fatal("invalid config accepted")
		}
	}
}

func TestNetworkRosterWatchLimit(t *testing.T) {
	r := networkRoster(t, testNetwork)
	var networks []*Network
	for range 64 {
		n, err := New(Config{App: testApp, Network: testNetwork, Keypair: guestKey(1), Roster: r})
		if err != nil {
			t.Fatal(err)
		}
		networks = append(networks, n)
	}
	defer func() {
		for _, n := range networks {
			_ = n.Close()
		}
	}()
	if n, err := New(Config{App: testApp, Network: testNetwork, Keypair: guestKey(1), Roster: r}); err == nil {
		_ = n.Close()
		t.Fatal("unbounded watchers")
	}
	_ = networks[0].Close()
	n, err := New(Config{App: testApp, Network: testNetwork, Keypair: guestKey(1), Roster: r})
	if err != nil {
		t.Fatal("closed network did not release watcher")
	}
	_ = n.Close()
}
