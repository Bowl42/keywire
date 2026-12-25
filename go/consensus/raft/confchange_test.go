package raft

import (
	"errors"
	"testing"

	"github.com/openvandra/keywire/go/consensus"
)

func TestChangeRejectsInvalidBatchBeforeProposal(t *testing.T) {
	k := &kernel{t: t, fs: newMemFS()}
	k.p = New(k, LAN)
	k.p.openFS = func(string) fsys { return k.fs }
	ep := consensus.Epoch{N: 1, Node: 1}
	if err := k.p.Start(consensus.Start{Self: 1, Epoch: ep, Members: walMembers[:1], Force: true}); err != nil {
		t.Fatal(err)
	}
	if !k.lead() {
		t.Fatal("sole voter did not lead")
	}
	before, commit := k.fs.durableLast()
	appended := k.p.appended
	batch := []consensus.Change{
		{Node: 2, Raft: 40, Role: consensus.Learner},
		{Node: 3, Raft: 40, Role: consensus.Learner},
	}
	if err := k.p.Change(batch); !errors.Is(err, consensus.ErrRaftIDBound) {
		t.Errorf("duplicate raft id: got %v, want ErrRaftIDBound", err)
	}
	if err := k.p.Change([]consensus.Change{{Node: 1, Remove: true}}); err == nil {
		t.Error("accepted removal of the last voter")
	}
	if last, hard := k.fs.durableLast(); last != before || hard != commit || k.p.appended != appended {
		t.Errorf("WAL last/commit changed from %d/%d to %d/%d, appended=%v", before, commit, last, hard, k.p.appended)
	}
	if k.failed || !k.p.running() || !k.p.Status().Leads {
		t.Error("invalid proposal stopped the leader")
	}
	k.p.Stop()
	k.failed = false
	if err := k.p.Start(consensus.Start{Self: 1, Epoch: ep, Applied: k.applied}); err != nil {
		t.Fatal(err)
	}
	k.p.Tick()
	if k.failed || !k.lead() {
		t.Fatal("failed on restart after rejecting the batch")
	}
	batch[1].Raft = 41
	if err := k.p.Change(batch); err != nil || len(k.p.Members()) != 3 {
		t.Fatalf("corrected batch: %v, members=%v", err, k.p.Members())
	}
}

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
