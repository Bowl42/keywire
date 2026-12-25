package raft

import (
	"testing"

	"github.com/openvandra/keywire/go/consensus"
)

// A member reached only through a relay calls an election 6–10 s after
// it last heard a leader, never later: 30 to 50 ticks.
func TestRelayedElectionsComeWithinTheirWindow(t *testing.T) {
	for i := range 60 {
		k := &kernel{t: t, fs: newMemFS()}
		k.p = New(k, Relayed)
		k.p.openFS = func(string) fsys { return k.fs }
		if err := k.p.Start(consensus.Start{Self: 1, Epoch: consensus.Epoch{N: 1, Node: 1}, Members: []consensus.Member{{ID: 1, Raft: 1, Role: consensus.Voter}}, Force: true}); err != nil {
			t.Fatal(err)
		}
		ticks := 0
		for !k.p.Status().Leads {
			k.p.Tick()
			ticks++
		}
		if ticks < 30 || ticks > 50 {
			t.Fatalf("run %d: an election after %d ticks", i, ticks)
		}
	}
}
