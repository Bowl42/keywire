package roster

import (
	"bytes"
	"testing"
)

func TestNetworkNameCompetingOwners(t *testing.T) {
	a, b := device("node-a"), device("node-b")
	network := NetworkID(a.pub)
	genesis := signed(t, a, network, payload(addKind, 1, a))
	add := signed(t, a, network, payload(addKind, 2, b))
	first := signed(t, a, network, payload(networkKind, 10, a))
	second := signed(t, b, network, payload(networkKind, 11, b))
	tied := signed(t, a, network, payload(networkKind, 11, a))
	wantTie := a.name
	if bytes.Compare(b.pub[:], a.pub[:]) > 0 {
		wantTie = b.name
	}
	for _, reverse := range []bool{false, true} {
		s := New(network)
		if name, ok := s.NetworkName(); ok || name != "" {
			t.Fatal("empty roster has a name")
		}
		applyOK(t, s, testNow, genesis, add, first)
		applyOK(t, s, testNow, second)
		if name, _ := s.NetworkName(); name != b.name {
			t.Fatal("higher sequence did not win")
		}
		if reverse {
			s = New(network)
			applyOK(t, s, testNow, tied, first, add, genesis)
			applyOK(t, s, testNow, second)
		} else {
			applyOK(t, s, testNow, tied)
		}
		if name, _ := s.NetworkName(); name != wantTie {
			t.Fatal("equal sequence did not choose greater signer")
		}
		winner := signed(t, b, network, payload(networkKind, 12, b))
		applyOK(t, s, testNow, winner)
		applyOK(t, s, testNow, signed(t, a, network, payload(removeKind, 13, b)))
		applyOK(t, s, testNow, winner)
		if name, _ := s.NetworkName(); name != a.name {
			t.Fatal("removed owner's name still counts")
		}
	}
}
