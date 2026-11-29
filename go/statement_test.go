package keywire

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func statementCode(err error) string {
	var se *StatementError
	if !errors.As(err, &se) {
		return ""
	}
	return se.Code
}

// signingRoster is a genesis roster, at a clock the test moves, with a
// member Key{4} that signs with phone.
func signingRoster(t *testing.T) (r *Roster, owner, phone Signer, clock *atomic.Int64) {
	t.Helper()
	clock = new(atomic.Int64)
	clock.Store(rosterNow.UnixMilli())
	owner, phone = NewSigner([32]byte{1}), NewSigner([32]byte{60})
	r, err := OpenRoster(GenesisNetwork(owner.Public()), MemoryRosterStore(), func() time.Time { return time.UnixMilli(clock.Load()) })
	if err != nil {
		t.Fatal(err)
	}
	grantTest(t, r, owner, Grant{Kind: GrantOwnerAdd, Signing: owner.Public(), Noise: Key{1}, Name: "Node"})
	grantTest(t, r, owner, Grant{Kind: GrantMember, Noise: Key{4}, Name: "Phone", Signing: phone.Public(), Expires: rosterNow.Add(time.Hour)})
	return r, owner, phone, clock
}

func signTest(t *testing.T, s Signer, r *Roster, purpose string, data []byte) Statement {
	t.Helper()
	st, err := SignStatement(s, r.id, purpose, data, r.domain)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestVerifyStatement(t *testing.T) {
	r, owner, phone, _ := signingRoster(t)
	st := signTest(t, phone, r, "doc.approve", []byte("v1"))
	peer, err := r.VerifyStatement(st, "doc.approve")
	if err != nil || peer.Key != (Key{4}) || peer.Role != RoleMember || peer.Name != "Phone" {
		t.Fatalf("member: %+v %v", peer, err)
	}
	peer, err = r.VerifyStatement(signTest(t, owner, r, "doc.approve", nil), "doc.approve")
	if err != nil || peer.Role != RoleOwner || peer.Node == (NodeID{}) {
		t.Fatalf("owner: %+v %v", peer, err)
	}
	b, err := st.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseStatement(b)
	id, _ := st.ID()
	if againID, _ := again.ID(); err != nil || againID != id || id == ([32]byte{}) || again.Purpose != "doc.approve" {
		t.Fatalf("round trip: %+v %v", again, err)
	}
	// A statement changed after signing does not encode out of bounds.
	st.Purpose = strings.Repeat("a", 300)
	if _, err := st.Bytes(); statementCode(err) != "purpose" {
		t.Fatalf("changed purpose: %v", err)
	}
	if _, err := st.ID(); statementCode(err) != "purpose" {
		t.Fatalf("changed purpose id: %v", err)
	}
	st.Purpose, st.Data = "doc.approve", make([]byte, MaxStatementData+1)
	if _, err := st.Bytes(); statementCode(err) != "data" {
		t.Fatalf("changed data: %v", err)
	}
	if members := r.Members(); members[0].SigningKey != phone.Public() {
		t.Fatalf("members %+v", members)
	}
}

// The purpose is checked first: a statement of another purpose fails
// "purpose" even when its signature or its signer would fail too.
func TestVerifyStatementPurposeFirst(t *testing.T) {
	r, _, phone, _ := signingRoster(t)
	st := signTest(t, phone, r, "doc.approve", nil)
	if _, err := r.VerifyStatement(st, "doc.reject"); statementCode(err) != "purpose" {
		t.Fatalf("other purpose: %v", err)
	}
	st.Signature[0] ^= 1
	if _, err := r.VerifyStatement(st, "doc.reject"); statementCode(err) != "purpose" {
		t.Fatalf("bad signature, other purpose: %v", err)
	}
	if _, err := r.VerifyStatement(st, "doc.approve"); statementCode(err) != "signature" {
		t.Fatalf("bad signature: %v", err)
	}
	stranger := signTest(t, NewSigner([32]byte{61}), r, "doc.approve", nil)
	if _, err := r.VerifyStatement(stranger, "doc.reject"); statementCode(err) != "purpose" {
		t.Fatalf("no signer, other purpose: %v", err)
	}
	if _, err := VerifyStatementProof(r.domain, r.id, stranger, "doc.reject", nil, rosterNow); statementCode(err) != "purpose" {
		t.Fatalf("proof, other purpose: %v", err)
	}
}

// Revocation and expiry fail every statement the signer made, earlier
// ones included; expiry has no grace.
func TestStatementInvalidatedByRevokeAndExpiry(t *testing.T) {
	r, owner, phone, clock := signingRoster(t)
	st := signTest(t, phone, r, "doc.approve", nil)
	if _, err := r.VerifyStatement(st, "doc.approve"); err != nil {
		t.Fatal(err)
	}
	clock.Store(rosterNow.Add(time.Hour).UnixMilli() - 1)
	if _, err := r.VerifyStatement(st, "doc.approve"); err != nil {
		t.Fatalf("before expiry: %v", err)
	}
	clock.Store(rosterNow.Add(time.Hour).UnixMilli())
	if _, err := r.VerifyStatement(st, "doc.approve"); statementCode(err) != "not_signer" {
		t.Fatalf("at expiry: %v", err)
	}
	// Still admitted to connect within the grace, but signing nothing.
	if _, _, ok := r.Admit(Key{4}); !ok {
		t.Fatal("not admitted within the grace")
	}
	clock.Store(rosterNow.UnixMilli())
	grantTest(t, r, owner, Grant{Kind: GrantRevoke, Noise: Key{4}})
	if _, err := r.VerifyStatement(st, "doc.approve"); statementCode(err) != "not_signer" {
		t.Fatalf("after revoke: %v", err)
	}
	if r.SignerProof(phone.Public()) != nil {
		t.Fatal("a proof of a revoked signer")
	}
}

// Two members naming one key, or a member naming an owner's, stand for
// neither; each still connects.
func TestStatementConflict(t *testing.T) {
	r, owner, phone, _ := signingRoster(t)
	grantTest(t, r, owner, Grant{Kind: GrantMember, Noise: Key{5}, Name: "Tablet", Signing: phone.Public(), Expires: rosterNow.Add(time.Hour)})
	st := signTest(t, phone, r, "doc.approve", nil)
	if _, err := r.VerifyStatement(st, "doc.approve"); statementCode(err) != "conflict" {
		t.Fatalf("two members: %v", err)
	}
	for _, k := range []Key{{4}, {5}} {
		if _, _, ok := r.Admit(k); !ok {
			t.Fatalf("%s not admitted", k)
		}
	}
	grantTest(t, r, owner, Grant{Kind: GrantMember, Noise: Key{5}, Name: "Tablet", Signing: owner.Public(), Expires: rosterNow.Add(2 * time.Hour)})
	if _, err := r.VerifyStatement(st, "doc.approve"); err != nil {
		t.Fatalf("the conflict did not end: %v", err)
	}
	if _, err := r.VerifyStatement(signTest(t, owner, r, "doc.approve", nil), "doc.approve"); statementCode(err) != "conflict" {
		t.Fatalf("member and owner: %v", err)
	}
}

// A grant without Signing drops the key; a renewal carrying it, and the
// re-signing before an owner-remove, keep it.
func TestMemberGrantCarriesSigningKey(t *testing.T) {
	r, owner, phone, _ := signingRoster(t)
	b := NewSigner([32]byte{2})
	grantTest(t, r, owner, Grant{Kind: GrantOwnerAdd, Noise: Key{2}, Signing: b.Public(), Name: "Beta"})
	grantTest(t, r, b, Grant{Kind: GrantMember, Noise: Key{4}, Name: "Phone", Signing: phone.Public(), Expires: rosterNow.Add(2 * time.Hour)})
	if err := r.RemoveOwner(owner, b.Public()); err != nil {
		t.Fatal(err)
	}
	st := signTest(t, phone, r, "doc.approve", nil)
	if peer, err := r.VerifyStatement(st, "doc.approve"); err != nil || peer.Key != (Key{4}) {
		t.Fatalf("after re-signing: %+v %v", peer, err)
	}
	grantTest(t, r, owner, Grant{Kind: GrantMember, Noise: Key{4}, Name: "Phone", Expires: rosterNow.Add(3 * time.Hour)})
	if _, err := r.VerifyStatement(st, "doc.approve"); statementCode(err) != "not_signer" {
		t.Fatalf("after a grant without the key: %v", err)
	}
	if err := r.Grant(owner, Grant{Kind: GrantMember, Noise: Key{4}, Name: "Phone", Signing: [32]byte{1}, Expires: rosterNow.Add(4 * time.Hour)}); err == nil {
		t.Fatal("granted an invalid signing key")
	}
}

// A signer proof verifies offline; a tampered one does not.
func TestStatementProof(t *testing.T) {
	r, owner, phone, _ := signingRoster(t)
	st := signTest(t, phone, r, "doc.approve", []byte("v1"))
	proof := r.SignerProof(phone.Public())
	if len(proof) != 2 {
		t.Fatalf("proof of %d records", len(proof))
	}
	peer, err := VerifyStatementProof(Domain{}, r.id, st, "doc.approve", proof, rosterNow)
	if err != nil || peer.Key != (Key{4}) || peer.Role != RoleMember {
		t.Fatalf("proof: %+v %v", peer, err)
	}
	tampered := [][]byte{append([]byte(nil), proof[0]...), proof[1]}
	tampered[0][len(tampered[0])-1] ^= 1
	if _, err := VerifyStatementProof(Domain{}, r.id, st, "doc.approve", tampered, rosterNow); statementCode(err) != "proof" {
		t.Fatalf("tampered: %v", err)
	}
	if _, err := VerifyStatementProof(Domain{}, r.id, st, "doc.approve", proof[:1], rosterNow); statementCode(err) != "proof" {
		t.Fatalf("chain cut: %v", err)
	}
	if _, err := VerifyStatementProof(Domain{}, r.id, st, "doc.approve", proof, rosterNow.Add(time.Hour)); statementCode(err) != "not_signer" {
		t.Fatalf("expired at now: %v", err)
	}
	if peer, err := VerifyStatementProof(Domain{}, r.id, signTest(t, owner, r, "doc.approve", nil), "doc.approve", r.SignerProof(owner.Public()), rosterNow); err != nil || peer.Role != RoleOwner {
		t.Fatalf("owner proof: %+v %v", peer, err)
	}
}

func TestSignStatementRefusesZeroSigner(t *testing.T) {
	if _, err := SignStatement(Signer{}, NetworkID{}, "doc", nil); err == nil {
		t.Fatal("signed with no key")
	}
	if _, err := SignStatement(NewSigner([32]byte{1}), NetworkID{}, "Doc", nil); statementCode(err) != "purpose" {
		t.Fatalf("bad purpose: %v", err)
	}
	if _, err := ParseStatement(make([]byte, 10)); statementCode(err) != "size" {
		t.Fatalf("short: %v", err)
	}
}
