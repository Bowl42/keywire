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

func TestRemoveGenesisOwner(t *testing.T) {
	r, a, _ := genesisTestRoster(t)
	b, c := NewSigner([32]byte{2}), NewSigner([32]byte{3})
	grantTest(t, r, a, Grant{Kind: GrantOwnerAdd, Noise: Key{2}, Signing: b.Public(), Name: "Beta"})
	grantTest(t, r, b, Grant{Kind: GrantOwnerAdd, Noise: Key{3}, Signing: c.Public(), Name: "Gamma"})
	grantTest(t, r, a, Grant{Kind: GrantMember, Noise: Key{4}, Name: "Tablet", Expires: rosterNow.Add(time.Hour)})
	grantTest(t, r, a, Grant{Kind: GrantNetwork, Name: "Home"})
	if err := r.RemoveOwner(b, a.Public()); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := r.Admit(Key{1}); ok {
		t.Fatal("removed genesis admitted")
	}
	for _, key := range []Key{{2}, {3}, {4}} {
		if _, _, ok := r.Admit(key); !ok {
			t.Fatalf("lost key %x", key[0])
		}
	}
	if name, ok := r.NetworkName(); !ok || name != "Home" {
		t.Fatalf("network name: %q %v", name, ok)
	}
	restored := openTestRoster(t, r.id, r.store)
	if len(restored.Owners()) != 2 || len(restored.Members()) != 1 {
		t.Fatalf("restored owners=%d members=%d", len(restored.Owners()), len(restored.Members()))
	}
	if name, ok := restored.NetworkName(); !ok || name != "Home" {
		t.Fatalf("restored network name: %q %v", name, ok)
	}
}

func TestRemoveOwnerFailuresDoNotPublish(t *testing.T) {
	for _, futureExpiry := range []bool{false, true} {
		t.Run(map[bool]string{false: "save", true: "expiry"}[futureExpiry], func(t *testing.T) {
			r, a, _ := genesisTestRoster(t)
			b := NewSigner([32]byte{2})
			grantTest(t, r, a, Grant{Kind: GrantOwnerAdd, Noise: Key{2}, Signing: b.Public(), Name: "Beta"})
			if futureExpiry {
				r.now = func() time.Time { return rosterNow.Add(24 * time.Hour) }
				grantTest(t, r, b, Grant{Kind: GrantMember, Noise: Key{3}, Name: "Tablet", Expires: rosterNow.Add(32 * 24 * time.Hour)})
				r.now = func() time.Time { return rosterNow }
			} else {
				r.store = &failingRosterStore{RosterStore: r.store, err: errors.New("save failed")}
			}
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
		})
	}
}
