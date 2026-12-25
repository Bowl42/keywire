package nodekit

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

// joinMember has a device join h as a member, answered yes.
func joinMember(t *testing.T, h *host, ids IdentityStore, rosters keywire.RosterStore) *Member {
	t.Helper()
	secret := h.openInvite(t)
	go func() {
		if _, err := h.answer(testCtx(t), true); err != nil {
			t.Error(err)
		}
	}()
	m, err := JoinMember(testCtx(t), ids, rosters, JoinOptions{
		App: testApp, URL: h.url, Remote: h.node.Identity.Keypair.Public, Network: h.node.Identity.Network,
		Secret: secret, Self: Self{Name: "Synthetic member"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestJoinMemberKeepsAMemberThatOpensAgain(t *testing.T) {
	h := newHost(t, nil)
	dir := t.TempDir()
	ids, rosters := IdentityFile(filepath.Join(dir, "identity.json")), RosterFile(filepath.Join(dir, "roster.json"))
	if _, err := OpenMember(ids, rosters, nil); !errors.Is(err, ErrNoMember) {
		t.Fatalf("opened no member: %v", err)
	}
	m := joinMember(t, h, ids, rosters)
	if m.Standing() != StandingOK || m.Identity.Network != h.node.Identity.Network {
		t.Fatalf("joined member standing %v", m.Standing())
	}
	if role, name, _ := h.node.Roster.Admit(m.Identity.Keypair.Public); role != keywire.RoleMember || name != "Synthetic member" {
		t.Fatalf("the host admits the member as %v %q", role, name)
	}
	if expires, ok := m.Expires(); !ok || time.Until(expires) < 29*24*time.Hour {
		t.Fatalf("grant expires %v", expires)
	}
	reopened, err := OpenMember(ids, rosters, nil)
	if err != nil || reopened.Identity != m.Identity || reopened.Standing() != StandingOK {
		t.Fatalf("reopened: %v", err)
	}
	// Its credentials are in the roster it kept.
	if len(reopened.Roster.Credentials(m.Identity.Keypair.Public)) == 0 {
		t.Fatal("no credentials kept")
	}
	if _, err := Open(ids, rosters, Self{Name: "Node"}, nil); err == nil {
		t.Fatal("opened a member as a Node")
	}
	if _, err := OpenMember(MemoryIdentityOf(h.node.Identity), MemoryRosterStoreOf(h.node.Roster.Records()), nil); err == nil {
		t.Fatal("opened a Node as a member")
	}
	opts := JoinOptions{App: testApp, URL: h.url, Remote: h.node.Identity.Keypair.Public, Network: h.node.Identity.Network, Self: Self{Name: "Again"}}
	if _, err := JoinMember(testCtx(t), ids, rosters, opts); !errors.Is(err, ErrHeld) {
		t.Fatalf("joined over a held Network: %v", err)
	}
	opts.Self.Meta = []byte{1}
	if _, err := JoinMember(testCtx(t), MemoryIdentity(), MemoryRosterStore(), opts); err == nil {
		t.Fatal("a member chose its own meta")
	}
}

// A member that does nothing but run its Network keeps connected to the
// Node, which renews its grant; the member hears of it, and of being
// revoked.
func TestMemberInUseIsRenewedAndToldOfItsStanding(t *testing.T) {
	h := newHost(t, func(cfg *keywire.Config, h *host) {
		approve := cfg.Approve
		cfg.Approve = func(ctx context.Context, p keywire.Pairing) keywire.Approval {
			a := approve(ctx, p)
			// A grant short enough that it is lapsing at once.
			a.Expires = time.Now().Add(2 * time.Hour)
			return a
		}
	})
	signer := h.node.Identity.Signer()
	// The host's record says where it is, as a Publisher would.
	if err := h.node.Roster.Grant(signer, keywire.Grant{Kind: keywire.GrantNode, Name: "Synthetic host", Endpoints: []string{h.url}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	m := joinMember(t, h, MemoryIdentity(), MemoryRosterStore())
	statuses := make(chan Status, 16)
	watch := &StandingWatch{Member: m, Every: 10 * time.Millisecond}
	go func() { _ = watch.Run(ctx, func(s Status) { statuses <- s }) }()
	next := func() Status {
		select {
		case s := <-statuses:
			return s
		case <-time.After(10 * time.Second):
			t.Fatal("no status")
			return Status{}
		}
	}
	if s := next(); s.Standing != StandingOK || !s.Lapsing {
		t.Fatalf("first status %+v", s)
	}
	// Renewal starts once the member has seen its grant lapsing, which it
	// would otherwise renew before the first status.
	renewal := &Renewal{Roster: h.node.Roster, Signer: signer, TemporaryEvery: 20 * time.Millisecond}
	go renewal.Run(ctx, h.net.Connected, func(err error) { t.Error(err) })
	cfg := m.Config()
	cfg.App = testApp
	cfg.LoopbackSecretFile = filepath.Join(t.TempDir(), "loopback-secret")
	n, err := keywire.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	for s := next(); s.Lapsing; s = next() {
	}
	if expires, _ := m.Expires(); time.Until(expires) < 29*24*time.Hour {
		t.Fatalf("renewed until %v", expires)
	}
	if err := h.node.Roster.Grant(signer, keywire.Grant{Kind: keywire.GrantRevoke, Noise: m.Identity.Keypair.Public}); err != nil {
		t.Fatal(err)
	}
	for s := next(); s.Standing != StandingRevoked; s = next() {
	}
}

// MemoryIdentityOf keeps id in memory.
func MemoryIdentityOf(id Identity) IdentityStore {
	s := MemoryIdentity()
	_ = s.Save(id)
	return s
}

// MemoryRosterStoreOf keeps records in memory.
func MemoryRosterStoreOf(records [][]byte) keywire.RosterStore {
	s := keywire.MemoryRosterStore()
	_ = s.Save(records)
	return s
}
