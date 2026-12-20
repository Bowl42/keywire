package raft

import (
	"testing"

	"github.com/Bowl42/keywire/go/consensus"
)

// compacting is a kernel that compacts after every entry, as the group's
// does after a membership change.
type compacting struct{ kernel }

func (k *compacting) Committed(ents []consensus.Entry) {
	k.kernel.Committed(ents)
	_ = k.p.Compact(consensus.SnapshotRef{Index: k.applied})
}

// A sole voter's change commits, applies and is compacted before Change
// returns: it is answered as made, not as busy.
func TestASoleVotersChangeIsAnsweredOnceMade(t *testing.T) {
	k := &compacting{kernel{t: t, fs: newMemFS()}}
	k.p = New(k, LAN)
	k.p.openFS = func(string) fsys { return k.fs }
	if err := k.p.Start(consensus.Start{Self: 1, Epoch: consensus.Epoch{N: 1, Node: 1}, Members: walMembers, Force: true}); err != nil {
		t.Fatal(err)
	}
	k.lead()
	if err := k.p.Change([]consensus.Change{{Node: 3, Raft: 3, Role: consensus.Learner}}); err != nil {
		t.Fatalf("a change the sole voter made: %v", err)
	}
	if len(k.p.Members()) != 3 {
		t.Fatalf("members %v", k.p.Members())
	}
}
