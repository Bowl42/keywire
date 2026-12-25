package keywire

import (
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

// signRaw signs p as s with the seq and expiry given, as a key used
// against the roster may, and merges it.
func signRaw(t *testing.T, r *Roster, s Signer, p *wirepb.RecordPayload) {
	t.Helper()
	env, err := roster.Sign(s.private, [32]byte(r.id), p, r.domain)
	if err != nil {
		t.Fatal(err)
	}
	result, err := r.Apply([][]byte{env})
	if err != nil || !result.Results[0].Accepted {
		t.Fatalf("not merged: %v %+v", err, result)
	}
}

func keyBytes(k Key) []byte { return k[:] }

// TestRemoveOwnerRetiresOverHostileRecords: no record another key signed
// holds off the genesis owner's retirement through RemoveOwner: not a
// name or a revoke at the greatest seq (the stolen genesis key's, or a
// removed owner's), nor a member whose seq lies ahead of this device's
// clock, by 2 s of skew or by a year.
func TestRemoveOwnerRetiresOverHostileRecords(t *testing.T) {
	r, a, _ := genesisTestRoster(t)
	b, m := NewSigner([32]byte{2}), NewSigner([32]byte{3})
	grantTest(t, r, a, Grant{Kind: GrantOwnerAdd, Noise: Key{2}, Signing: b.Public(), Name: "Beta"})
	grantTest(t, r, a, Grant{Kind: GrantOwnerAdd, Noise: Key{3}, Signing: m.Public(), Name: "Removed"})
	grantTest(t, r, a, Grant{Kind: GrantOwnerRemove, Signing: m.Public()})
	now := uint64(rosterNow.UnixMilli())
	lifetime := uint64(roster.MaxMemberLifetime.Milliseconds())
	signRaw(t, r, a, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_NETWORK, Seq: roster.MaxInteger, Name: "Home"})
	signRaw(t, r, m, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_REVOKE, Seq: roster.MaxInteger, SubjectNoiseKey: keyBytes(Key{9})})
	skewed, ahead := now+2000, now+365*24*3600*1000
	signRaw(t, r, a, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_MEMBER, Seq: skewed, SubjectNoiseKey: keyBytes(Key{4}), Name: "Skewed", ExpiresMs: skewed + lifetime})
	signRaw(t, r, a, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_MEMBER, Seq: ahead, SubjectNoiseKey: keyBytes(Key{5}), Name: "Ahead", ExpiresMs: ahead + lifetime - 1})
	if err := r.RemoveOwner(b, a.Public()); err != nil {
		t.Fatal(err)
	}
	if !r.Retired() || r.Orphaned() {
		t.Fatal("not retired")
	}
	if name, ok := r.NetworkName(); !ok || name != "Home" {
		t.Fatalf("name %q", name)
	}
	// The members carried over, each for at most the lifetime of the
	// record that carries it.
	members := r.Members()
	if len(members) != 2 {
		t.Fatalf("members %+v", members)
	}
	for _, mb := range members {
		if mb.Signer != b.Public() || mb.ExpiresMs > mb.Seq+lifetime {
			t.Fatalf("member %+v", mb)
		}
	}
	// And b signs on as before: its own seq was not pushed to the end.
	grantTest(t, r, b, Grant{Kind: GrantMember, Noise: Key{6}, Name: "Later", Expires: rosterNow.Add(time.Hour)})
	if _, _, ok := r.Admit(Key{6}); !ok {
		t.Fatal("a grant after retirement refused")
	}
}

// TestRemoveOwnerRetireOnce: the genesis owner is retired once, by an
// owner other than itself; a failure publishes nothing.
func TestRemoveOwnerRetireOnce(t *testing.T) {
	r, a, _ := genesisTestRoster(t)
	b := NewSigner([32]byte{2})
	grantTest(t, r, a, Grant{Kind: GrantOwnerAdd, Noise: Key{2}, Signing: b.Public(), Name: "Beta"})
	before := r.Records()
	if err := r.RemoveOwner(a, a.Public()); err == nil || r.Retired() || len(r.Records()) != len(before) {
		t.Fatal("the genesis owner retired itself")
	}
	if err := r.RemoveOwner(b, a.Public()); err != nil {
		t.Fatal(err)
	}
	after := r.Records()
	if err := r.RemoveOwner(b, a.Public()); err == nil || len(r.Records()) != len(after) {
		t.Fatal("retired twice")
	}
}
