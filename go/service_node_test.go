package keywire

import (
	"bytes"
	"net"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Bowl42/keywire/go/internal/wirepb"
)

// serviceTestSigner signs as the service of these tests.
var serviceTestSigner = NewSigner([32]byte{61})

func newTestKeypair(t testing.TB) Keypair {
	t.Helper()
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

// grantService makes key a service in r, signed by testSigner.
func grantService(t testing.TB, r *Roster, signing [32]byte, key Key, node NodeID) {
	t.Helper()
	grantTest(t, r, testSigner, Grant{Kind: GrantService, Signing: signing, Noise: key, Node: node, Name: "Files", App: "example.files", Expires: time.Now().Add(time.Hour)})
}

func TestGrantService(t *testing.T) {
	r := networkRoster(t, testNetwork)
	signing := serviceTestSigner.Public()
	grantService(t, r, signing, Key{1}, NodeID{})
	first := r.Services()
	if len(first) != 1 || first[0].App != "example.files" || first[0].NoiseKey != (Key{1}) || first[0].Node == (NodeID{}) || first[0].Signer != testSigner.Public() {
		t.Fatalf("services are %+v", first)
	}
	if role, name, ok := r.Admit(Key{1}); !ok || role != RoleService || name != "Files" {
		t.Fatalf("admitted as %v %q %v", role, name, ok)
	}
	if p := r.peer(Key{1}); p.App != "example.files" || p.Node != first[0].Node || !p.isNode() {
		t.Fatalf("the peer is %+v", p)
	}
	if _, ok := r.NodeOf(Key{1}); ok {
		t.Fatal("NodeOf takes the service for an owner")
	}
	if len(r.Members()) != 0 {
		t.Fatal("the service is a member")
	}

	// A second owner grants it another Noise key: the new record counts
	// whatever the clocks of the two, and the Node stays the same.
	second := NewSigner([32]byte{62})
	grantTest(t, r, testSigner, Grant{Kind: GrantOwnerAdd, Signing: second.Public(), Noise: Key{2}, Name: "Second"})
	r.now = func() time.Time { return time.Now().Add(-time.Minute) }
	grantTest(t, r, second, Grant{Kind: GrantService, Signing: signing, Noise: Key{3}, Name: "Files", App: "example.files", Expires: time.Now().Add(time.Hour)})
	r.now = time.Now
	if _, _, ok := r.Admit(Key{1}); ok {
		t.Fatal("the replaced key is still admitted")
	}
	if now := r.Services(); len(now) != 1 || now[0].NoiseKey != (Key{3}) || now[0].Node != first[0].Node {
		t.Fatalf("services are %+v", now)
	}

	// It signs its own node record, one after another, and nothing else.
	for _, url := range []string{"ws://a.example/", "ws://b.example/"} {
		grantTest(t, r, serviceTestSigner, Grant{Kind: GrantNode, Name: "Files", Endpoints: []string{url}})
		if got := r.Services()[0].Endpoints; !slices.Equal(got, []string{url}) {
			t.Fatalf("endpoints are %v", got)
		}
	}
	for name, g := range map[string]Grant{
		"member":  {Kind: GrantMember, Noise: Key{4}, Name: "Phone", Expires: time.Now().Add(time.Hour)},
		"revoke":  {Kind: GrantRevoke, Noise: Key{2}},
		"owner":   {Kind: GrantOwnerAdd, Signing: signing, Noise: Key{3}, Name: "Files"},
		"service": {Kind: GrantService, Signing: signing, Noise: Key{3}, Name: "Files", App: "example.other", Expires: time.Now().Add(time.Hour)},
		"network": {Kind: GrantNetwork, Name: "Mine"},
	} {
		if r.Grant(serviceTestSigner, g) == nil {
			t.Errorf("the service signed a %s record", name)
		}
	}
	for name, g := range map[string]Grant{
		"no app":        {App: "", Expires: time.Now().Add(time.Hour)},
		"a bad app":     {App: "Example Files", Expires: time.Now().Add(time.Hour)},
		"too long life": {App: "example.files", Expires: time.Now().Add(46 * 24 * time.Hour)},
	} {
		g.Kind, g.Signing, g.Noise, g.Name = GrantService, signing, Key{3}, "Files"
		if r.Grant(testSigner, g) == nil {
			t.Errorf("granted a service with %s", name)
		}
	}
	if v := r.Services(); len(v) != 1 || v[0].App != "example.files" {
		t.Fatalf("services are %+v", v)
	}
}

func TestMemberApp(t *testing.T) {
	r := networkRoster(t, testNetwork)
	grantTest(t, r, testSigner, Grant{Kind: GrantMember, Noise: Key{5}, Name: "Phone", App: "example.chat", Expires: time.Now().Add(time.Hour)})
	if m := r.Members(); len(m) != 1 || m[0].App != "example.chat" || r.App(Key{5}) != "example.chat" || r.peer(Key{5}).App != "example.chat" {
		t.Fatalf("members are %+v", m)
	}
	if r.App(Key{99}) != "" || r.App(Key{6}) != "" {
		t.Fatal("an owner or a stranger has an application")
	}
}

// syncOnce runs one roster exchange between a and b over a fresh
// connection, with or without named services on either side.
func syncOnce(t *testing.T, a, b *Roster, aServices, bServices bool) error {
	t.Helper()
	x, y := net.Pipe()
	local, remote := connPaths(t, testCtx(t), newFramedStream(x), newFramedStream(y))
	local.sync, remote.sync = newRosterSync(a), newRosterSync(b)
	local.sync.services, remote.sync.services = aServices, bServices
	remote.registerService(1, remote.sync.serve)
	err := local.syncRoster(testCtx(t))
	_ = local.Close()
	_ = remote.Close()
	return err
}

func TestRosterSyncServices(t *testing.T) {
	base := networkRoster(t, testNetwork)
	fork := func() *Roster {
		r := networkRoster(t, testNetwork)
		if _, err := r.Apply(base.Records()); err != nil {
			t.Fatal(err)
		}
		return r
	}
	grantService(t, base, serviceTestSigner.Public(), Key{1}, NodeID{1})
	grantService(t, base, NewSigner([32]byte{63}).Public(), Key{2}, NodeID{2})
	a, b := fork(), fork()
	grantTest(t, a, serviceTestSigner, Grant{Kind: GrantNode, Name: "Files", Endpoints: []string{"ws://a.example/"}})
	grantTest(t, b, NewSigner([32]byte{63}), Grant{Kind: GrantNode, Name: "Chat", Endpoints: []string{"ws://b.example/"}})
	grantTest(t, b, testSigner, Grant{Kind: GrantRevoke, Noise: Key{7}})

	// Without the feature the exchange goes on as before: what owners
	// signed is synced, revokes included, and what services signed is not.
	if err := syncOnce(t, a, b, false, false); err != nil {
		t.Fatal(err)
	}
	if !a.Revoked(Key{7}) || len(a.Records()) != len(b.Records()) || reflect.DeepEqual(a.Records(), b.Records()) {
		t.Fatal("the plain exchange did not sync just what owners signed")
	}
	// A side that did not agree the feature refuses the digests.
	if err := syncOnce(t, a, b, true, false); err == nil {
		t.Fatal("service digests taken without the feature")
	}
	if err := syncOnce(t, a, b, true, true); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a.Records(), b.Records()) {
		t.Fatal("the services' records were not synced")
	}
	// In step, neither side has anything to send.
	summary := a.summary(true)
	if len(summary.ServiceDigests) != serviceDigestsSize || len(b.differingRecords(summary, true)) != 0 {
		t.Fatal("rosters in step differ")
	}
	// One that holds none of them says nothing, and is sent them all.
	empty := networkRoster(t, testNetwork)
	if s := empty.summary(true); len(s.ServiceDigests) != 0 || len(a.differingRecords(&wirepb.RosterSummary{Signers: a.summary(false).Signers}, true)) != 2 {
		t.Fatal("a roster without services' records is not sent them")
	}
}

func TestRosterSummaryServiceDigests(t *testing.T) {
	good := make([]byte, serviceDigestsSize)
	good[40] = 1
	for name, c := range map[string]struct {
		digests []byte
		ok      bool
	}{
		"whole": {good, true},
		"none":  {nil, true},
		"short": {good[:serviceDigestsSize-1], false},
		"long":  {append(slices.Clone(good), 1), false},
		"zero":  {make([]byte, serviceDigestsSize), false},
	} {
		var wire bytes.Buffer
		if err := writeRosterFrame(&wire, &wirepb.RosterSummary{ServiceDigests: c.digests}); err != nil {
			t.Fatal(err)
		}
		if _, err := readRosterSummary(&wire); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A service is dialed at the endpoints and relays of its node record, as
// an owner is, and by a member that knows it from the roster alone.
func TestDialService(t *testing.T) {
	service, member := newDevice(t, testNetwork), newDevice(t, testNetwork)
	r := member.net.cfg.Roster
	admitKey(t, r, member.kp.Public)
	grantService(t, r, serviceTestSigner.Public(), service.kp.Public, NodeID{})
	grantTest(t, r, serviceTestSigner, Grant{Kind: GrantNode, Name: "Files", Endpoints: []string{service.url}})
	if _, err := service.net.cfg.Roster.Apply(r.Records()); err != nil {
		t.Fatal(err)
	}
	c, err := member.net.dialPeer(service.kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	if p := c.Peer(); p.Role != RoleService || p.App != "example.files" || p.Node != r.Services()[0].Node || p.Name != "Files" {
		t.Fatalf("connected to %+v", p)
	}
}

func TestDialServiceThroughRelay(t *testing.T) {
	r, err := NewRelay(RelayConfig{})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(r)
	t.Cleanup(func() { _ = r.Close(); srv.Close() })
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/"
	roster := networkRoster(t, testNetwork)
	service, member := newTestKeypair(t), newTestKeypair(t)
	admitKey(t, roster, member.Public)
	grantService(t, roster, serviceTestSigner.Public(), service.Public, NodeID{})
	grantTest(t, roster, serviceTestSigner, Grant{Kind: GrantNode, Name: "Files", Relays: []string{url}})
	start := func(kp Keypair, relays ...string) *Network {
		own := networkRoster(t, testNetwork)
		if _, err := own.Apply(roster.Records()); err != nil {
			t.Fatal(err)
		}
		n, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: own, Limits: DefaultLimits(), Relays: func() []string { return relays }})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close() })
		return n
	}
	server := start(service, url)
	waitFor(t, "the service did not register", func() bool { return relayConn(server, url) != nil })
	c, err := start(member).dialPeer(service.Public)
	if err != nil {
		t.Fatal(err)
	}
	if p := c.Peer(); p.Role != RoleService || !p.Relayed {
		t.Fatalf("connected to %+v", p)
	}
}

// An owner takes its NodeID back from a service that registered by it, and
// a service never takes an owner's; a service's own later key takes over
// from the one it replaced.
func TestRelayServiceRegistration(t *testing.T) {
	r := relayTestServer(t, RelayConfig{})
	node := NodeID{9}
	registered := func() Key {
		r.mu.Lock()
		defer r.mu.Unlock()
		s := r.nodes[relayNode{testNetwork, node}]
		if s == nil {
			return Key{}
		}
		return s.conn.Peer().Key
	}
	service := func(signing Signer) (Keypair, Config) {
		kp, own := newTestKeypair(t), networkRoster(t, testNetwork)
		grantService(t, own, signing.Public(), kp.Public, node)
		return kp, Config{Network: testNetwork, Keypair: kp, Roster: own}
	}
	first, firstCfg := service(serviceTestSigner)
	s := relayRegister(t, r, firstCfg)
	if s == nil || registered() != first.Public {
		t.Fatal("the service did not register")
	}
	if s.registered != nil {
		t.Fatal("the relay's services were told of a service")
	}
	if _, cfg := service(NewSigner([32]byte{64})); relayRegister(t, r, cfg) != nil || registered() != first.Public {
		t.Fatal("another service took the registration")
	}
	time.Sleep(2 * time.Millisecond)
	rotated, rotatedCfg := service(serviceTestSigner)
	if relayRegister(t, r, rotatedCfg) == nil || registered() != rotated.Public {
		t.Fatal("the service's later key did not take over")
	}
	if relayRegister(t, r, firstCfg) != nil || registered() != rotated.Public {
		t.Fatal("the replaced key took the registration back")
	}
	owner := newTestKeypair(t)
	ownerRoster := networkRoster(t, testNetwork)
	grantTest(t, ownerRoster, testSigner, Grant{Kind: GrantOwnerAdd, Signing: NewSigner([32]byte{65}).Public(), Noise: owner.Public, Node: node, Name: "Node"})
	if relayRegister(t, r, Config{Network: testNetwork, Keypair: owner, Roster: ownerRoster}) == nil || registered() != owner.Public {
		t.Fatal("the owner did not take its Node over from a service")
	}
	if relayRegister(t, r, rotatedCfg) != nil || registered() != owner.Public {
		t.Fatal("a service displaced an owner")
	}
}

// A relay has no grace: it refuses a service at the end of its record, and
// ends the session of one it admitted.
func TestRelayEndsLapsedService(t *testing.T) {
	r := relayTestServer(t, RelayConfig{})
	kp, own := newTestKeypair(t), networkRoster(t, testNetwork)
	expires := time.Now().Add(500 * time.Millisecond)
	grantTest(t, own, testSigner, Grant{Kind: GrantService, Signing: serviceTestSigner.Public(), Noise: kp.Public, Name: "Files", App: "example.files", Expires: expires})
	cfg := Config{Network: testNetwork, Keypair: kp, Roster: own}
	s := relayRegister(t, r, cfg)
	if s == nil {
		t.Fatal("the service did not register")
	}
	r.wait(s, testCtx(t))
	if time.Now().Before(expires.Truncate(time.Millisecond)) || testCtx(t).Err() != nil {
		t.Fatal("the session ended before the record")
	}
	if _, _, ok := own.Admit(kp.Public); !ok {
		t.Fatal("the roster has no grace")
	}
	if relayRegister(t, r, cfg) != nil {
		t.Fatal("a lapsed service registered")
	}
}

func TestRoleFeedTakesServices(t *testing.T) {
	d := newDevice(t, testNetwork)
	before := d.net.admissions()
	grantService(t, d.net.cfg.Roster, serviceTestSigner.Public(), d.kp.Public, NodeID{})
	if d.net.selfRole() != RoleService || d.net.admissions() == before {
		t.Fatal("becoming a service left the feeds as they were")
	}
	before = d.net.admissions()
	grantTest(t, d.net.cfg.Roster, testSigner, Grant{Kind: GrantService, Signing: serviceTestSigner.Public(), Noise: d.kp.Public, Name: "Files", App: "example.other", Expires: time.Now().Add(time.Hour)})
	if d.net.admissions() == before {
		t.Fatal("another application left the feeds as they were")
	}
}
