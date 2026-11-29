package roster

import (
	"reflect"
	"strings"
	"testing"
)

func TestRemovalGrants(t *testing.T) {
	s, keys, network, _ := chain(t, 3)
	a, b, c, d := keys[0], keys[1], keys[2], keys[3]
	member, revoked := device("tablet"), device("revoked")
	applyOK(t, s, testNow,
		signed(t, b, network, payload(memberKind, 10, member)),
		signed(t, d, network, payload(memberKind, 11, revoked)),
		signed(t, a, network, payload(revokeKind, 12, revoked)),
	)
	before := s.Records()
	grants, err := s.RemovalGrants(a.pub, b.pub, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(grants) != 3 {
		t.Fatalf("grants: %v", grants)
	}
	if !reflect.DeepEqual(before, s.Records()) {
		t.Fatal("planning mutated state")
	}
	records := [][]byte{signed(t, a, network, payload(removeKind, 20, b))}
	for i, p := range grants {
		originalSeq := p.Seq
		p.Seq = testSeq(uint64(21 + i))
		switch p.Kind {
		case memberKind:
			if p.Name != member.name || p.ExpiresMs != payload(memberKind, 10, member).ExpiresMs || originalSeq != testSeq(10) {
				t.Fatal("member changed")
			}
		case addKind:
			if [32]byte(p.SubjectSigningKey) != c.pub && [32]byte(p.SubjectSigningKey) != d.pub {
				t.Fatal("wrong owner")
			}
		default:
			t.Fatal("unexpected kind")
		}
		records = append(records, signed(t, a, network, p))
	}
	if !reflect.DeepEqual(before, s.Records()) {
		t.Fatal("returned payloads alias state")
	}
	applyOK(t, s, testNow, records...)
	if _, _, ok := s.Admit(b.noise, testNow); ok {
		t.Fatal("removed owner admitted")
	}
	for _, key := range []identity{a, c, d, member} {
		if _, _, ok := s.Admit(key.noise, testNow); !ok {
			t.Fatalf("lost %s", key.name)
		}
	}
	if _, _, ok := s.Admit(revoked.noise, testNow); ok {
		t.Fatal("revoked member restored")
	}
}

func TestRemovalRefusals(t *testing.T) {
	s, keys, _, _ := chain(t, 2)
	for _, tc := range []struct {
		signer, target [32]byte
		want           string
	}{
		{keys[1].pub, keys[1].pub, "this Node"},
		{keys[1].pub, keys[0].pub, "genesis"},
		{keys[2].pub, keys[1].pub, "remove it from another Node"},
		{keys[0].pub, device("unknown").pub, "unknown"},
		{device("outsider").pub, keys[1].pub, "not an owner"},
	} {
		if _, err := s.RemovalGrants(tc.signer, tc.target, testNow); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("want %q: %v", tc.want, err)
		}
	}
}

func TestRemovalAlternateChain(t *testing.T) {
	s, keys, network, _ := chain(t, 2)
	applyOK(t, s, testNow, signed(t, keys[0], network, payload(addKind, 10, keys[2])))
	grants, err := s.RemovalGrants(keys[2].pub, keys[1].pub, testNow)
	if err != nil || len(grants) != 0 {
		t.Fatalf("alternate chain: %v %v", grants, err)
	}
	// A caller owns the returned payloads.
	grants, err = s.RemovalGrants(keys[0].pub, keys[2].pub, testNow)
	if err != nil || len(grants) != 0 {
		t.Fatalf("leaf: %v %v", grants, err)
	}
}
