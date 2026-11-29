package roster

import (
	"bytes"
	"testing"
)

func TestCredentialParentSelection(t *testing.T) {
	s, keys, network, adds := chain(t, 3)
	phone := device("phone-1")
	// A high-sequence longer route cannot displace a shortest-chain parent.
	long := signed(t, keys[3], network, payload(addKind, 100, keys[1]))
	short := signed(t, keys[0], network, payload(addKind, 10, keys[2]))
	shortNew := signed(t, keys[0], network, payload(addKind, 11, keys[2]))
	member := signed(t, keys[2], network, payload(memberKind, 101, phone))
	applyOK(t, s, testNow, long, short, shortNew, member)
	depth, parents := s.parents()
	if depth[keys[2].pub] != 1 || !bytes.Equal(parents[keys[2].pub].envelope, shortNew) {
		t.Fatal("did not choose highest grant at shortest depth")
	}
	records := s.Credentials(phone.noise, testNow)
	if len(records) != 3 || !bytes.Equal(records[0], member) || !bytes.Equal(records[1], shortNew) || !bytes.Equal(records[2], adds[0]) {
		t.Fatal("incorrect member chain")
	}
	// The owner's own best counting grant comes before its signer's chain.
	records = s.Credentials(keys[1].noise, testNow)
	if len(records) != 4 || !bytes.Equal(records[0], long) || !bytes.Equal(records[1], adds[3]) || !bytes.Equal(records[2], shortNew) {
		t.Fatal("incorrect owner grant or chain")
	}
}

func TestCredentialDepthLimit(t *testing.T) {
	s, keys, network, _ := chain(t, 9)
	for _, depth := range []int{8, 9} {
		phone := device("phone-depth")
		env := signed(t, keys[depth], network, payload(memberKind, uint64(50+depth), phone))
		applyOK(t, s, testNow, env)
		records := s.Credentials(phone.noise, testNow)
		if (len(records) > 0) != (depth == 8) {
			t.Fatalf("depth %d: %d records", depth, len(records))
		}
		if depth == 8 && len(records) != MaxOwnerDepth+2 {
			t.Fatal("expected member plus eight owner grants and genesis")
		}
	}
	// The depth bound caps any reachable credential list at ten records.
	if MaxOwnerDepth+2 > MaxCredentials {
		t.Fatal("depth bound exceeds credential bound")
	}
}
