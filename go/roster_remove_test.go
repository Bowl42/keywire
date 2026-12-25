package keywire

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/wirepb"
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

// TestRemoveOwnerOfFullGrants removes, and retires, an owner that signed as
// many services and members as a roster admits, more than one batch holds: in
// one merge, which a roster that syncs it takes too.
func TestRemoveOwnerOfFullGrants(t *testing.T) {
	for name, genesis := range map[string]bool{"removed": false, "genesis": true} {
		t.Run(name, func(t *testing.T) {
			r, a, _ := genesisTestRoster(t)
			b := NewSigner([32]byte{2})
			grantTest(t, r, a, Grant{Kind: GrantOwnerAdd, Noise: Key{2}, Signing: b.Public(), Name: "Beta"})
			signer, target := a, b
			if genesis {
				signer, target = b, a
			}
			id := func(kind byte, i int) [32]byte { return [32]byte{kind, byte(i >> 8), byte(i), 1} }
			now := uint64(rosterNow.UnixMilli())
			var envs [][]byte
			add := func(p *wirepb.RecordPayload) {
				p.Seq, p.Name, p.ExpiresMs = now, "Device", now+uint64(time.Hour.Milliseconds())
				env, err := roster.Sign(target.private, [32]byte(r.id), p, r.domain)
				if err != nil {
					t.Fatal(err)
				}
				envs = append(envs, env)
			}
			for i := range roster.MaxServices {
				noise, signing, node := id(3, i), NewSigner(id(4, i)).Public(), id(5, i)
				add(&wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_SERVICE, SubjectNoiseKey: noise[:], SubjectSigningKey: signing[:], NodeId: node[:16], App: "example.files"})
			}
			for i := range roster.MaxMembers {
				noise := id(6, i)
				add(&wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_MEMBER, SubjectNoiseKey: noise[:]})
			}
			for batch := range slices.Chunk(envs, roster.MaxBatch) {
				if _, err := r.Apply(batch); err != nil {
					t.Fatal(err)
				}
			}
			remote := openTestRoster(t, r.id, MemoryRosterStore())
			if err := remote.applySyncRecords(r.Records()); err != nil {
				t.Fatal(err)
			}
			store := &countingRosterStore{RosterStore: MemoryRosterStore()}
			r.store = store
			notifications := 0
			unwatch, err := r.Watch(func() { notifications++ })
			if err != nil {
				t.Fatal(err)
			}
			defer unwatch()
			if err := r.RemoveOwner(signer, target.Public()); err != nil {
				t.Fatal(err)
			}
			if store.saves != 1 || notifications != 1 {
				t.Fatalf("saves %d, notifications %d", store.saves, notifications)
			}
			if len(r.Services()) != roster.MaxServices || len(r.Members()) != roster.MaxMembers || len(r.Owners()) != 1 {
				t.Fatalf("%d services, %d members and %d owners are left", len(r.Services()), len(r.Members()), len(r.Owners()))
			}
			if err := remote.applySyncRecords(r.Records()); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(remote.Records(), r.Records()) {
				t.Fatal("the removal did not sync")
			}
		})
	}
}

// TestRemoveOwnerKeepsRecordsOfOwnersItAdded removes an owner that added
// another, which signed many records: that one is added again, and its
// records stay as they are, with no copies beside them. Its service that has
// not expired is still admitted, by the record it signed.
func TestRemoveOwnerKeepsRecordsOfOwnersItAdded(t *testing.T) {
	const members = 200
	for _, services := range []int{0, 600, roster.MaxServiceRecords - 2} {
		t.Run(fmt.Sprint(services), func(t *testing.T) {
			r, a, _ := genesisTestRoster(t)
			b, c := NewSigner([32]byte{2}), NewSigner([32]byte{3})
			grantTest(t, r, a, Grant{Kind: GrantOwnerAdd, Noise: Key{2}, Signing: b.Public(), Name: "Beta"})
			grantTest(t, r, b, Grant{Kind: GrantOwnerAdd, Noise: Key{3}, Signing: c.Public(), Name: "Gamma"})
			id := func(kind byte, i int) [32]byte { return [32]byte{kind, byte(i >> 8), byte(i), 1} }
			now := uint64(rosterNow.UnixMilli())
			var envs, kept [][]byte
			add := func(s Signer, p *wirepb.RecordPayload) {
				p.Seq, p.Name = now, "Device"
				if p.ExpiresMs == 0 {
					p.ExpiresMs = now + uint64(time.Hour.Milliseconds())
				}
				env, err := roster.Sign(s.private, [32]byte(r.id), p, r.domain)
				if err != nil {
					t.Fatal(err)
				}
				envs = append(envs, env)
				if s.Public() == c.Public() {
					kept = append(kept, env)
				}
			}
			service := func(s Signer, i int, noise [32]byte, expires uint64) {
				signing, node := NewSigner(id(4, i)).Public(), id(5, i)
				add(s, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_SERVICE, SubjectNoiseKey: noise[:], SubjectSigningKey: signing[:], NodeId: node[:16], App: "example.files", ExpiresMs: expires})
			}
			for i := range services {
				// Expired, they take records but no room of admitted services.
				service(c, i, id(3, 0), 1)
			}
			service(b, services, id(3, 1), 0)
			live := id(3, 2)
			service(c, services+1, live, 0)
			liveIsAdmitted := func(when string) {
				t.Helper()
				i := slices.IndexFunc(r.Services(), func(v Service) bool { return v.NoiseKey == Key(live) })
				if i < 0 || r.Services()[i].Signer != c.Public() {
					t.Fatalf("%s: the services are %+v", when, r.Services())
				}
				if role, _, ok := r.Admit(Key(live)); !ok || role != RoleService {
					t.Fatalf("%s: the service is admitted as %v, %v", when, role, ok)
				}
			}
			for i := range members {
				noise := id(6, i)
				add(c, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_MEMBER, SubjectNoiseKey: noise[:]})
			}
			noise := id(7, 0)
			add(b, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_MEMBER, SubjectNoiseKey: noise[:]})
			if err := r.applySyncRecords(envs); err != nil {
				t.Fatal(err)
			}
			before, admitted := r.Records(), len(r.Services())
			if len(before) != 3+len(envs) {
				t.Fatalf("%d records, want %d", len(before), 3+len(envs))
			}
			liveIsAdmitted("before the removal")
			remote := openTestRoster(t, r.id, MemoryRosterStore())
			if err := remote.applySyncRecords(before); err != nil {
				t.Fatal(err)
			}
			if err := r.RemoveOwner(a, b.Public()); err != nil {
				t.Fatal(err)
			}
			liveIsAdmitted("after the removal")
			// The owner-remove and the new owner-add; the copies of what the
			// removed owner signed itself take the place of the originals.
			after := r.Records()
			if len(after) != len(before)+2 {
				t.Fatalf("%d records became %d", len(before), len(after))
			}
			held := make(map[string]bool, len(after))
			for _, env := range after {
				held[string(env)] = true
			}
			for _, env := range kept {
				if !held[string(env)] {
					t.Fatal("a record of the owner added again is gone")
				}
			}
			if len(r.Owners()) != 2 || len(r.Services()) != admitted || len(r.Members()) != members+1 {
				t.Fatalf("%d owners, %d services and %d members are left", len(r.Owners()), len(r.Services()), len(r.Members()))
			}
			if err := remote.applySyncRecords(after); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(remote.Records(), after) {
				t.Fatal("the removal did not sync")
			}
		})
	}
}

// TestRenameAfterRemovingHostileOwner: what a removed owner signed at the
// greatest seq and the roster keeps, its owner-adds and owner-removes, does
// not hold off a rename. Nor does a name of an owner no longer active.
func TestRenameAfterRemovingHostileOwner(t *testing.T) {
	r, a, _ := genesisTestRoster(t)
	b, c := NewSigner([32]byte{2}), NewSigner([32]byte{3})
	grantTest(t, r, a, Grant{Kind: GrantOwnerAdd, Noise: Key{2}, Signing: b.Public(), Name: "Beta"})
	signing, node, gone := c.Public(), NodeID{3}, NewSigner([32]byte{4}).Public()
	signRaw(t, r, b, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_OWNER_ADD, Seq: roster.MaxInteger - 1, SubjectSigningKey: signing[:], SubjectNoiseKey: keyBytes(Key{3}), NodeId: node[:], Name: "Gamma"})
	signRaw(t, r, b, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_OWNER_REMOVE, Seq: roster.MaxInteger, SubjectSigningKey: gone[:]})
	// Seqs of records other than names never matter.
	grantTest(t, r, a, Grant{Kind: GrantNetwork, Name: "First"})
	signRaw(t, r, c, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_NETWORK, Seq: roster.MaxInteger, Name: "Hostile"})
	if err := r.Grant(a, Grant{Kind: GrantNetwork, Name: "Second"}); err == nil {
		t.Fatal("renamed over a name at the greatest seq")
	}
	// Without its grants carried over: c is an owner no more, its name held.
	grantTest(t, r, a, Grant{Kind: GrantOwnerRemove, Signing: b.Public()})
	grantTest(t, r, a, Grant{Kind: GrantNetwork, Name: "Third"})
	if name, _ := r.NetworkName(); name != "Third" {
		t.Fatalf("the Network is named %q", name)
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
