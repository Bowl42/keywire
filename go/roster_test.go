package keywire

import (
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"
)

var rosterNow = time.UnixMilli(1800000000000)

func openTestRoster(t testing.TB, network NetworkID, store RosterStore) *Roster {
	t.Helper()
	r, err := OpenRoster(network, store, func() time.Time { return rosterNow })
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func grantTest(t testing.TB, r *Roster, signer Signer, grant Grant) {
	t.Helper()
	if err := r.Grant(signer, grant); err != nil {
		t.Fatal(err)
	}
}

func genesisTestRoster(t testing.TB) (*Roster, Signer, Key) {
	t.Helper()
	signer, key := NewSigner([32]byte{1}), Key{1}
	r := openTestRoster(t, GenesisNetwork(signer.Public()), MemoryRosterStore())
	grantTest(t, r, signer, Grant{Kind: GrantOwnerAdd, Signing: signer.Public(), Noise: key, Name: "Node"})
	return r, signer, key
}

func TestRosterGrants(t *testing.T) {
	r, signer, node := genesisTestRoster(t)
	if role, name, ok := r.Admit(node); !ok || role != RoleOwner || name != "Node" {
		t.Fatal("genesis not admitted")
	}
	if NewSigner([32]byte{1}).Public() != signer.Public() {
		t.Fatal("unstable signer")
	}
	key := Key{2}
	grantTest(t, r, signer, Grant{Kind: GrantMember, Noise: key, Name: "Phone", Expires: rosterNow.Add(time.Hour)})
	if role, name, ok := r.Admit(key); !ok || role != RoleMember || name != "Phone" {
		t.Fatal("member not admitted")
	}
	if members := r.Members(); len(members) != 1 || members[0].Seq != uint64(rosterNow.UnixMilli()+1) || members[0].Signer != signer.Public() {
		t.Fatalf("members: %+v", members)
	}
	grantTest(t, r, signer, Grant{Kind: GrantRevoke, Noise: key})
	if _, _, ok := r.Admit(key); ok {
		t.Fatal("revoked member admitted")
	}
}

func TestRosterCredentials(t *testing.T) {
	r, signer, _ := genesisTestRoster(t)
	key := Key{2}
	grantTest(t, r, signer, Grant{Kind: GrantMember, Noise: key, Name: "Phone", Expires: rosterNow.Add(time.Hour)})
	for _, network := range []NetworkID{r.id, {99}} {
		fresh := openTestRoster(t, network, MemoryRosterStore())
		if _, err := fresh.Apply(r.Credentials(key)); err != nil {
			t.Fatal(err)
		}
		if _, _, ok := fresh.Admit(key); ok != (network == r.id) {
			t.Fatal("credentials network admission")
		}
	}
}

type failingRosterStore struct {
	RosterStore
	err error
}

func (s *failingRosterStore) Save(records [][]byte) error {
	if s.err != nil {
		return s.err
	}
	return s.RosterStore.Save(records)
}

func TestRosterPersistenceFailure(t *testing.T) {
	source, signer, key := genesisTestRoster(t)
	store := &failingRosterStore{RosterStore: MemoryRosterStore(), err: errors.New("save failed")}
	r := openTestRoster(t, source.id, store)
	if _, err := r.Apply(source.Records()); !errors.Is(err, store.err) {
		t.Fatalf("save: %v", err)
	}
	if _, _, ok := r.Admit(key); ok || len(r.Records()) != 0 {
		t.Fatal("failed save published")
	}
	if err := r.Grant(signer, Grant{Kind: GrantOwnerAdd, Signing: signer.Public(), Noise: key, Name: "Node"}); !errors.Is(err, store.err) {
		t.Fatalf("grant save: %v", err)
	}
	select {
	case <-r.Changed():
		t.Fatal("failed save notified")
	default:
	}
	store.err = nil
	if _, err := r.Apply(source.Records()); err != nil {
		t.Fatal(err)
	}
	before, _ := store.Load()
	store.err = errors.New("must not save duplicate")
	if result, err := r.Apply(source.Records()); err != nil || result.Changed {
		t.Fatalf("duplicate: %+v %v", result, err)
	}
	after, _ := store.Load()
	if !reflect.DeepEqual(before, after) {
		t.Fatal("duplicate saved")
	}
}

func TestRosterConcurrentGrantsAndNotifications(t *testing.T) {
	r, signer, _ := genesisTestRoster(t)
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			grantTest(t, r, signer, Grant{Kind: GrantMember, Noise: Key{byte(i + 2)}, Name: "Phone", Expires: rosterNow.Add(time.Hour)})
		})
	}
	wg.Wait()
	seqs := map[uint64]bool{}
	for _, m := range r.Members() {
		if seqs[m.Seq] {
			t.Fatal("reused sequence")
		}
		seqs[m.Seq] = true
	}
	if len(seqs) != 32 {
		t.Fatal("missing grants")
	}
	select {
	case <-r.Changed():
	default:
		t.Fatal("no change notification")
	}
	select {
	case <-r.Changed():
		t.Fatal("changes did not coalesce")
	default:
	}
}

func TestRosterExpiryUsesCurrentClock(t *testing.T) {
	now := rosterNow
	signer := NewSigner([32]byte{1})
	r, err := OpenRoster(GenesisNetwork(signer.Public()), MemoryRosterStore(), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	grantTest(t, r, signer, Grant{Kind: GrantOwnerAdd, Signing: signer.Public(), Noise: Key{1}, Name: "Node"})
	grantTest(t, r, signer, Grant{Kind: GrantMember, Noise: Key{2}, Name: "Phone", Expires: now.Add(time.Hour)})
	now = now.Add(time.Hour + 5*time.Minute)
	if _, _, ok := r.Admit(Key{2}); ok || len(r.Members()) != 0 {
		t.Fatal("expiry did not use current clock")
	}
	if role, _, ok := r.Admit(Key{1}); !ok || role != RoleOwner {
		t.Fatal("owner expired")
	}
}

func TestRosterGrantSequenceAfterRetention(t *testing.T) {
	r, signer, _ := genesisTestRoster(t)
	for range 10 {
		grantTest(t, r, signer, Grant{Kind: GrantRevoke, Noise: Key{2}})
	}
	grantTest(t, r, signer, Grant{Kind: GrantMember, Noise: Key{3}, Name: "Phone", Expires: rosterNow.Add(time.Hour)})
	if members := r.Members(); len(members) != 1 || members[0].Seq != uint64(rosterNow.UnixMilli()+11) {
		t.Fatalf("retention reused a grant sequence: %+v", members)
	}
}
