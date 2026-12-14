package keywire

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

type countingRosterStore struct {
	RosterStore
	saves int
}

func (s *countingRosterStore) Save(records [][]byte) error {
	s.saves++
	return s.RosterStore.Save(records)
}

func TestRemoveOwnerAtomic(t *testing.T) {
	r, a, _ := genesisTestRoster(t)
	b, c := NewSigner([32]byte{2}), NewSigner([32]byte{3})
	grantTest(t, r, a, Grant{Kind: GrantOwnerAdd, Noise: Key{2}, Signing: b.Public(), Name: "Beta"})
	grantTest(t, r, b, Grant{Kind: GrantOwnerAdd, Noise: Key{3}, Signing: c.Public(), Name: "Gamma"})
	grantTest(t, r, b, Grant{Kind: GrantMember, Noise: Key{4}, Name: "Tablet", Expires: rosterNow.Add(time.Hour)})
	grantTest(t, r, c, Grant{Kind: GrantMember, Noise: Key{5}, Name: "Phone", Expires: rosterNow.Add(2 * time.Hour)})
	store := &countingRosterStore{RosterStore: MemoryRosterStore()}
	r.store = store
	notifications := 0
	unwatch, err := r.Watch(func() {
		notifications++
		if _, _, ok := r.Admit(Key{2}); ok {
			t.Error("removal not published")
		}
		for _, key := range []Key{{3}, {4}, {5}} {
			if _, _, ok := r.Admit(key); !ok {
				t.Error("partial removal published")
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer unwatch()
	if err := r.RemoveOwner(a, b.Public()); err != nil {
		t.Fatal(err)
	}
	if store.saves != 1 || notifications != 1 {
		t.Fatalf("saves %d, notifications %d", store.saves, notifications)
	}
	members := r.Members()
	if len(members) != 2 || members[0].Name != "Tablet" || members[0].ExpiresMs != uint64(rosterNow.Add(time.Hour).UnixMilli()) {
		t.Fatalf("members changed: %+v", members)
	}
	restored := openTestRoster(t, r.id, store)
	if len(restored.Owners()) != 2 || len(restored.Members()) != 2 {
		t.Fatal("removal did not persist")
	}
}

func TestRemoveOwnerFailuresDoNotPublish(t *testing.T) {
	r, a, _ := genesisTestRoster(t)
	b := NewSigner([32]byte{2})
	grantTest(t, r, a, Grant{Kind: GrantOwnerAdd, Noise: Key{2}, Signing: b.Public(), Name: "Beta"})
	r.store = &failingRosterStore{RosterStore: r.store, err: errors.New("save failed")}
	before := r.Records()
	if err := r.RemoveOwner(a, b.Public()); err == nil {
		t.Fatal("expected failure")
	}
	if !reflect.DeepEqual(before, r.Records()) {
		t.Fatal("failed removal published")
	}
	if _, _, ok := r.Admit(Key{2}); !ok {
		t.Fatal("owner lost on failure")
	}
}

// TestRemoveOwnerCarriesMemberAheadOfClock: a member the removed owner
// signed while this device's clock was behind, its expiry past 31 days
// from now, no longer fails the removal: it is carried over for the 31
// days its new record allows.
func TestRemoveOwnerCarriesMemberAheadOfClock(t *testing.T) {
	r, a, _ := genesisTestRoster(t)
	b := NewSigner([32]byte{2})
	grantTest(t, r, a, Grant{Kind: GrantOwnerAdd, Noise: Key{2}, Signing: b.Public(), Name: "Beta"})
	r.now = func() time.Time { return rosterNow.Add(24 * time.Hour) }
	grantTest(t, r, b, Grant{Kind: GrantMember, Noise: Key{3}, Name: "Tablet", Expires: rosterNow.Add(32 * 24 * time.Hour)})
	r.now = func() time.Time { return rosterNow }
	if err := r.RemoveOwner(a, b.Public()); err != nil {
		t.Fatal(err)
	}
	members := r.Members()
	if len(members) != 1 || members[0].Signer != a.Public() || members[0].ExpiresMs > members[0].Seq+uint64((31*24*time.Hour).Milliseconds()) {
		t.Fatalf("members %+v", members)
	}
}
