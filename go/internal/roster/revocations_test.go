package roster

import (
	"bytes"
	"testing"
)

func TestRevocationsOrder(t *testing.T) {
	s, keys, network, adds := chain(t, 3)
	member := device("member")
	removed := signed(t, keys[0], network, payload(removeKind, 10, keys[3]))
	revoke := signed(t, keys[2], network, payload(revokeKind, 11, member))
	applyOK(t, s, testNow, signed(t, keys[1], network, payload(memberKind, 12, member)), signed(t, keys[0], network, payload(nodeKind, 13, keys[0])), removed, revoke)
	got := s.Revocations(true)
	// Owner-adds by their signer's depth, then owner-removes, then revokes;
	// no member or node record.
	want := append(append([][]byte{}, adds...), removed, revoke)
	if len(got) != len(want) {
		t.Fatalf("%d records, want %d", len(got), len(want))
	}
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Fatalf("record %d out of order", i)
		}
	}
	// Merged in this order, batch by batch, every record is accepted.
	fresh := New(network)
	for _, r := range got {
		if res, err := fresh.ApplyRevocations([][]byte{r}, testNow); err != nil || !res.Results[0].Accepted {
			t.Fatalf("a record refused in order: %v %+v", err, res)
		}
	}
}

func TestApplyRevocationsKinds(t *testing.T) {
	s, a, network, genesis := newGenesis(t)
	member := signed(t, a, network, payload(memberKind, 2, device("member")))
	node := signed(t, a, network, payload(nodeKind, 3, a))
	guest := New(network)
	res, err := guest.ApplyRevocations([][]byte{genesis, member, node}, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Results[0].Accepted || res.Results[1].Code != CodeKind || res.Results[2].Code != CodeKind {
		t.Fatalf("results %+v", res.Results)
	}
	if _, _, err := RestoreRevocations(network, [][]byte{genesis, member}, testNow); codeOf(err) != CodeKind {
		t.Fatalf("restore took a member record: %v", err)
	}
	if _, _, err := RestoreRevocations(network, [][]byte{genesis}, testNow); err != nil {
		t.Fatal(err)
	}
	// A clone merges apart from its original.
	clone := s.Clone()
	applyOK(t, clone, testNow, member)
	if len(s.Records()) != 1 || len(clone.Records()) != 2 {
		t.Fatal("a clone's merge changed its original")
	}
}
