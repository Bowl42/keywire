package keywire

import (
	"errors"
	"testing"
)

func TestTransitAdmission(t *testing.T) {
	route, first, last := transitFixture(t, testNetwork)
	cfg := first.cfg
	cfg.Transit = &TransitSite{Route: route, Terminal: true, SigningSeed: first.cfg.Transit.SigningSeed}
	if cfg.checkTransit() == nil {
		t.Fatal("first site accepted terminal role")
	}
	owner := Peer{Key: Key{1}, Node: NodeID{2}, Role: RoleOwner, claim: &nodeClaim{}}
	issue := func(i byte) transitTicket {
		tok, err := ticket(NodeID{i}, owner.Key, false)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	tok := issue(3)
	reject := func(r *Relay, tk transitTicket, p Peer, want error) {
		t.Helper()
		if _, free, err := r.reserve(tk, p); !errors.Is(err, want) || free != nil {
			t.Fatalf("reservation: %v, want %v", err, want)
		}
	}
	reject(last, tok, owner, ErrUnreachable)
	member := owner
	member.Role = RoleMember
	reject(first, tok, member, ErrRefused)
	reject(first, issue(2), owner, ErrRefused)
	guest := tok
	guest[72] = 1
	reject(first, guest, owner, ErrRefused)
	reserve := func(tk transitTicket) func() {
		t.Helper()
		_, free, err := first.reserve(tk, owner)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(free)
		return free
	}
	free := reserve(tok)
	reject(first, tok, owner, ErrRefused)
	reserve(issue(4))
	reject(first, issue(5), owner, ErrBusy)
	free()
	free()
	reject(first, tok, owner, ErrRefused)
	if first.DrainTransit() != 1 {
		t.Fatal("incorrect reservation count")
	}
	reject(first, issue(6), owner, ErrRefused)
}

func TestTransitOwnerCapacity(t *testing.T) {
	_, first, _ := transitFixture(t, testNetwork)
	for i := byte(1); i <= 17; i++ {
		p := Peer{Key: Key{i}, Node: NodeID{i}, Role: RoleOwner, claim: &nodeClaim{}}
		tok, err := ticket(NodeID{100 + i}, p.Key, false)
		if err != nil {
			t.Fatal(err)
		}
		_, free, err := first.reserve(tok, p)
		if i == 17 {
			if !errors.Is(err, ErrBusy) {
				t.Fatalf("owner limit: %v", err)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(free)
	}
}
