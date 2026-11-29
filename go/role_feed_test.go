package keywire

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func rosterWatchers(r *Roster) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.watchers)
}

func feedExtension(service byte, feed **RoleFeed) Extension {
	return Extension{Service: service, Serve: func(*Conn, *Stream) {}, Attach: func(a Attachment) error {
		*feed = a.Role
		return nil
	}}
}

// waitChanged waits for a signal of f, failing after a while.
func waitChanged(t *testing.T, f *RoleFeed) {
	t.Helper()
	select {
	case <-f.Changed():
	case <-time.After(5 * time.Second):
		t.Fatal("no change signalled")
	}
}

// GenerationStartsAtOne, SinceInitialValues: attach gets a feed at
// generation 1, each Since 1 if the device holds that standing, else 0.
func TestAttachGetsRoleFeed(t *testing.T) {
	kp, _ := GenerateKeypair()
	for name, tc := range map[string]struct {
		keys []Key
		want RoleState
	}{
		"member":       {[]Key{kp.Public}, RoleState{Role: RoleMember, Generation: 1, AdmittedSince: 1, Roster: 1}},
		"not admitted": {nil, RoleState{Role: RoleNone, Generation: 1, Roster: 1}},
	} {
		var got Attachment
		ext := Extension{Service: 16, Serve: func(*Conn, *Stream) {}, Attach: func(a Attachment) error { got = a; return nil }}
		n, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: networkRoster(t, testNetwork, tc.keys...), Extensions: []Extension{ext}, Passive: true})
		if err != nil {
			t.Fatal(err)
		}
		if got.Self != kp.Public || got.Role == nil {
			t.Fatalf("%s: attached with %+v", name, got)
		}
		if s := got.Role.State(); s != tc.want {
			t.Errorf("%s: state %+v, want %+v", name, s, tc.want)
		}
		_ = n.Close()
	}
}

func TestOwnerAtAttach(t *testing.T) {
	kp, _ := GenerateKeypair()
	r := networkRoster(t, testNetwork)
	grantTest(t, r, testSigner, Grant{Kind: GrantOwnerAdd, Signing: NewSigner([32]byte{61}).Public(), Noise: kp.Public, Node: NodeID{61}, Name: "Node"})
	var feed *RoleFeed
	n, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: r, Extensions: []Extension{feedExtension(16, &feed)}, Passive: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n.Close() }()
	if s := feed.State(); s != (RoleState{Role: RoleOwner, Generation: 1, OwnerSince: 1, AdmittedSince: 1, Roster: 1}) {
		t.Fatalf("state %+v", s)
	}
}

// FeedsAreBroadcast: each feed follows the device's role, each
// extension's alike; signals coalesce, and the state read after one has
// every change before it.
func TestRoleFeedFollowsRole(t *testing.T) {
	kp, _ := GenerateKeypair()
	r := networkRoster(t, testNetwork)
	var a, b *RoleFeed
	n, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: r, Extensions: []Extension{feedExtension(16, &a), feedExtension(17, &b)}, Passive: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n.Close() }()
	if a == b {
		t.Fatal("two extensions share a feed")
	}
	admitKey(t, r, kp.Public)
	for _, f := range []*RoleFeed{a, b} {
		waitChanged(t, f)
		if s := f.State(); s != (RoleState{Role: RoleMember, Generation: 2, AdmittedSince: 2, Roster: 2}) {
			t.Fatalf("after admission %+v", s)
		}
	}
	grantTest(t, r, testSigner, Grant{Kind: GrantOwnerAdd, Signing: NewSigner([32]byte{62}).Public(), Noise: kp.Public, Node: NodeID{62}, Name: "Node"})
	for _, f := range []*RoleFeed{a, b} {
		waitChanged(t, f)
		if s := f.State(); s != (RoleState{Role: RoleOwner, Generation: 3, OwnerSince: 3, AdmittedSince: 2, Roster: 3}) {
			t.Fatalf("after owner add %+v", s)
		}
	}
	if b.State() != a.State() {
		t.Fatalf("feeds differ: %+v %+v", a.State(), b.State())
	}
}

// RoleChangeBetweenSnapshotAndWait: a change after a read but before the
// wait is still signalled.
func TestRoleChangeBetweenSnapshotAndWait(t *testing.T) {
	kp, _ := GenerateKeypair()
	r := networkRoster(t, testNetwork)
	var f *RoleFeed
	n, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: r, Extensions: []Extension{feedExtension(16, &f)}, Passive: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n.Close() }()
	before := f.State()
	admitKey(t, r, kp.Public)
	waitChanged(t, f)
	if f.State().Generation <= before.Generation {
		t.Fatal("signal without a later generation")
	}
}

func TestFeedClosesWithNetwork(t *testing.T) {
	kp, _ := GenerateKeypair()
	var f *RoleFeed
	n, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: networkRoster(t, testNetwork, kp.Public), Extensions: []Extension{feedExtension(16, &f)}, Passive: true})
	if err != nil {
		t.Fatal(err)
	}
	_ = n.Close()
	if _, open := <-f.Changed(); open {
		t.Fatal("Changed signalled rather than closed")
	}
	if !f.State().Closed {
		t.Fatal("Changed closed before Closed was set")
	}
	f.set(RoleOwner, false)
	if s := f.State(); s.Role != RoleMember || s.Generation != 1 {
		t.Fatalf("an ended feed changed: %+v", s)
	}
}

// Signals coalesce: two changes before a read are one signal, and the
// state read after it has both; owner -> member -> owner leaves OwnerSince
// past any generation read before.
func TestRoleFeedCoalesces(t *testing.T) {
	f := newRoleFeed(RoleOwner)
	f.set(RoleMember, false)
	f.set(RoleOwner, false)
	<-f.Changed()
	select {
	case <-f.Changed():
		t.Fatal("two signals")
	default:
	}
	if s := f.State(); s != (RoleState{Role: RoleOwner, Generation: 3, OwnerSince: 3, AdmittedSince: 1, Roster: 1}) {
		t.Fatalf("state %+v", s)
	}
}

func TestGenerationAtBoundEndsFeed(t *testing.T) {
	f := newRoleFeed(RoleMember)
	f.state.Generation = MaxGeneration - 1
	f.set(RoleOwner, false)
	if s := f.State(); s.Generation != MaxGeneration || s.Closed {
		t.Fatalf("at the bound %+v", s)
	}
	<-f.Changed()
	f.set(RoleMember, false)
	s := f.State()
	if !s.Closed || s.Generation != MaxGeneration || s.Role != RoleOwner {
		t.Fatalf("past the bound %+v", s)
	}
	if _, open := <-f.Changed(); open {
		t.Fatal("not closed past the bound")
	}
}

func TestGoStateReadersConcurrent(t *testing.T) {
	f := newRoleFeed(RoleNone)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 1000 {
				if s := f.State(); s.Generation == 0 {
					t.Error("generation 0")
				}
			}
		})
	}
	for i := range 1000 {
		f.set([]Role{RoleMember, RoleNone}[i%2], false)
	}
	wg.Wait()
	if g := f.State().Generation; g != 1001 {
		t.Fatalf("generation %d", g)
	}
}

// An invalid Config attaches nothing and leaves no roster watch.
func TestInvalidConfigAttachesNothing(t *testing.T) {
	kp, _ := GenerateKeypair()
	r := networkRoster(t, testNetwork, kp.Public)
	var attached atomic.Int32
	ext := Extension{Service: 16, Serve: func(*Conn, *Stream) {}, Attach: func(Attachment) error { attached.Add(1); return nil }}
	valid := func() Config {
		return Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: r, Extensions: []Extension{ext}, Passive: true}
	}
	for name, change := range map[string]func(*Config){
		"app":         func(c *Config) { c.App = "" },
		"keypair":     func(c *Config) { c.Keypair = Keypair{} },
		"invites":     func(c *Config) { c.Invites = func() []Invite { return nil } },
		"limits":      func(c *Config) { c.Limits.PendingHandshakes = -1 },
		"stun":        func(c *Config) { c.STUN = []string{"not an address"} },
		"extension":   func(c *Config) { c.Extensions = append(c.Extensions, Extension{Service: 16, Serve: ext.Serve}) },
		"no serve":    func(c *Config) { c.Extensions = append(c.Extensions, Extension{Service: 17}) },
		"low service": func(c *Config) { c.Extensions = append(c.Extensions, Extension{Service: 3, Serve: ext.Serve}) },
	} {
		cfg := valid()
		change(&cfg)
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: taken", name)
		}
		if attached.Load() != 0 || rosterWatchers(r) != 0 {
			t.Fatalf("%s: attached %d, roster watchers %d", name, attached.Load(), rosterWatchers(r))
		}
	}
}

// SecondExtensionFailsAfterFirstAttached: New fails, the first's feed
// ends, and nothing New started remains.
func TestSecondExtensionFailsAfterFirstAttached(t *testing.T) {
	kp, _ := GenerateKeypair()
	r := networkRoster(t, testNetwork, kp.Public)
	var first *RoleFeed
	refuse := errors.New("refused")
	_, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: r, Extensions: []Extension{
		feedExtension(16, &first),
		{Service: 17, Serve: func(*Conn, *Stream) {}, Attach: func(Attachment) error { return refuse }},
	}})
	if !errors.Is(err, refuse) {
		t.Fatalf("New: %v", err)
	}
	if !first.State().Closed {
		t.Fatal("the first feed did not end")
	}
	if _, open := <-first.Changed(); open {
		t.Fatal("the first feed's Changed is open")
	}
	if rosterWatchers(r) != 0 {
		t.Fatal("the roster watch remains")
	}
}

// AttachIsLast: Attach runs after the roster watch is registered and
// before any connection is dialed, and a roster change made while
// attaching reaches the feed (NoGapBetweenFeedSnapshotAndWatch).
func TestAttachIsLast(t *testing.T) {
	kp, _ := GenerateKeypair()
	r := networkRoster(t, testNetwork)
	var attached atomic.Bool
	var early atomic.Bool
	dialed := make(chan struct{}, 1)
	var f *RoleFeed
	ext := Extension{Service: 16, Serve: func(*Conn, *Stream) {}, Attach: func(a Attachment) error {
		f = a.Role
		if rosterWatchers(r) != 1 {
			t.Error("attached before the roster watch")
		}
		admitKey(t, r, kp.Public)
		attached.Store(true)
		return nil
	}}
	n, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: r, Extensions: []Extension{ext},
		peerOptions: &peerOptions{dial: func(context.Context, string, Key) (*Conn, error) {
			if !attached.Load() {
				early.Store(true)
			}
			select {
			case dialed <- struct{}{}:
			default:
			}
			return nil, errors.New("no")
		}, now: time.Now, random: func() float64 { return 0 }}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n.Close() }()
	if s := f.State(); s.Role != RoleMember || s.Generation != 2 {
		t.Fatalf("a change while attaching was missed: %+v", s)
	}
	if early.Load() {
		t.Fatal("dialed before Attach returned")
	}
}

// rosterFeed starts a Network on r attached to one feed.
func rosterFeed(t *testing.T, kp Keypair, r *Roster) (*Network, *RoleFeed) {
	t.Helper()
	var f *RoleFeed
	n, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: r, Extensions: []Extension{feedExtension(16, &f)}, Passive: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	return n, f
}

// RosterCountRisesOnEveryChange: a device added, removed, revoked, a role
// changed, a guest share closed: each raises the count by one, whatever
// the device's own role does.
func TestRosterCountRisesOnEveryChange(t *testing.T) {
	kp, _ := GenerateKeypair()
	r := networkRoster(t, testNetwork, kp.Public)
	n, f := rosterFeed(t, kp, r)
	other, _ := GenerateKeypair()
	want := uint64(1)
	step := func(what string, change func()) {
		t.Helper()
		change()
		want++
		waitChanged(t, f)
		if s := f.State(); s.Roster != want || s.Role != RoleMember || s.Generation != 1 {
			t.Fatalf("after %s: %+v, want roster %d", what, s, want)
		}
	}
	step("a member added", func() { admitKey(t, r, other.Public) })
	step("a member renewed", func() {
		grantTest(t, r, testSigner, Grant{Kind: GrantMember, Noise: other.Public, Name: "Phone", Expires: time.Now().Add(48 * time.Hour)})
	})
	step("a member revoked", func() { grantTest(t, r, testSigner, Grant{Kind: GrantRevoke, Noise: other.Public}) })
	owner := NewSigner([32]byte{63})
	step("an owner added", func() {
		grantTest(t, r, testSigner, Grant{Kind: GrantOwnerAdd, Signing: owner.Public(), Noise: Key{63}, Node: NodeID{63}, Name: "Node"})
	})
	step("an owner removed", func() { grantTest(t, r, testSigner, Grant{Kind: GrantOwnerRemove, Signing: owner.Public()}) })
	step("a guest share closed", func() { n.CloseGuests([16]byte{1}) })
	// The device's own role: generation and count both rise.
	grantTest(t, r, testSigner, Grant{Kind: GrantOwnerAdd, Signing: NewSigner([32]byte{64}).Public(), Noise: kp.Public, Node: NodeID{64}, Name: "Self"})
	waitChanged(t, f)
	if s := f.State(); s.Roster != want+1 || s.Role != RoleOwner || s.Generation != 2 {
		t.Fatalf("after its own role changed: %+v", s)
	}
}

// RosterCountUnchangedWithoutAdmissionChange: a record that admits no one
// anew, such as the Network's name, leaves the count and signals nothing.
func TestRosterCountUnchangedWithoutAdmissionChange(t *testing.T) {
	kp, _ := GenerateKeypair()
	r := networkRoster(t, testNetwork, kp.Public)
	n, f := rosterFeed(t, kp, r)
	grantTest(t, r, testSigner, Grant{Kind: GrantNetwork, Name: "Home"})
	n.updateFeeds()
	select {
	case <-f.Changed():
		t.Fatalf("signalled: %+v", f.State())
	default:
	}
	if s := f.State(); s.Roster != 1 {
		t.Fatalf("count %d", s.Roster)
	}
}

// RosterCountRisesOnPeerExpiry: the periodic check finds another device's
// admission expired, which changes no record.
func TestRosterCountRisesOnPeerExpiry(t *testing.T) {
	kp, _ := GenerateKeypair()
	var mu sync.Mutex
	now := time.Now()
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	r, err := OpenRoster(testNetwork, MemoryRosterStore(), clock)
	if err != nil {
		t.Fatal(err)
	}
	grantTest(t, r, testSigner, Grant{Kind: GrantOwnerAdd, Signing: testSigner.Public(), Noise: Key{99}, Name: "Node"})
	grantTest(t, r, testSigner, Grant{Kind: GrantMember, Noise: kp.Public, Name: "Self", Expires: now.Add(30 * 24 * time.Hour)})
	other, _ := GenerateKeypair()
	grantTest(t, r, testSigner, Grant{Kind: GrantMember, Noise: other.Public, Name: "Phone", Expires: now.Add(time.Hour)})
	n, f := rosterFeed(t, kp, r)
	mu.Lock()
	now = now.Add(2 * time.Hour)
	mu.Unlock()
	n.updateFeeds() // what the admission check does every minute
	waitChanged(t, f)
	if s := f.State(); s.Roster != 2 || s.Role != RoleMember {
		t.Fatalf("after the peer expired: %+v", s)
	}
}

func TestRosterCountAtBoundEndsFeed(t *testing.T) {
	f := newRoleFeed(RoleMember)
	f.state.Roster = MaxGeneration - 1
	f.set(RoleMember, true)
	if s := f.State(); s.Roster != MaxGeneration || s.Closed {
		t.Fatalf("at the bound %+v", s)
	}
	<-f.Changed()
	f.set(RoleMember, true)
	if s := f.State(); !s.Closed || s.Roster != MaxGeneration {
		t.Fatalf("past the bound %+v", s)
	}
	if _, open := <-f.Changed(); open {
		t.Fatal("not closed past the bound")
	}
}

// RosterNoGapAtAttach: an admission change made while extensions attach
// reaches the feed's count.
func TestRosterNoGapAtAttach(t *testing.T) {
	kp, _ := GenerateKeypair()
	r := networkRoster(t, testNetwork, kp.Public)
	other, _ := GenerateKeypair()
	var f *RoleFeed
	ext := Extension{Service: 16, Serve: func(*Conn, *Stream) {}, Attach: func(a Attachment) error {
		f = a.Role
		admitKey(t, r, other.Public)
		return nil
	}}
	n, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: r, Extensions: []Extension{ext}, Passive: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n.Close() }()
	waitChanged(t, f)
	if s := f.State(); s.Roster != 2 {
		t.Fatalf("count %d after a change during attach", s.Roster)
	}
}
