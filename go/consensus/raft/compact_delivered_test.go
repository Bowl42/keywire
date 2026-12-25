package raft

import (
	"errors"
	"testing"

	pb "go.etcd.io/raft/v3/raftpb"

	"github.com/openvandra/keywire/go/consensus"
)

// A member whose kernel is ahead of its log's commit, as after a crash
// between installing a snapshot and recording it, compacts no further
// than raft has handed out: raft still reads the entries below.
func TestAKernelAheadCompactsNoFurtherThanDelivered(t *testing.T) {
	n := newPair(t)
	for range 200 {
		n.ps[1].Tick()
		n.deliver()
		if n.ps[1].Status().Leads {
			break
		}
	}
	ld := n.ps[1]
	if !ld.Status().Leads {
		t.Fatal("no leader")
	}
	// The follower's answers are lost: it holds entries past the commit.
	n.drop = func(m *pb.Message) bool { return m.GetFrom() == 2 }
	for range 10 {
		if _, err := ld.Propose([]byte("e")); err != nil {
			t.Fatal(err)
		}
		n.deliver()
	}
	fl := n.ps[2]
	commit := fl.Status().Commit
	last, _ := fl.st.LastIndex()
	if last <= commit+1 {
		t.Fatalf("the follower holds %d, committed %d", last, commit)
	}
	fl.Stop()
	h := n.hosts[2]
	fl = New(h, LAN)
	fl.openFS = func(string) fsys { return h.fs }
	if err := fl.Start(consensus.Start{Self: 2, Epoch: consensus.Epoch{N: 1, Node: 1}, Applied: last}); err != nil {
		t.Fatal(err)
	}
	n.ps[2] = fl
	if err := fl.Compact(consensus.SnapshotRef{Index: last}); !errors.Is(err, consensus.ErrBusy) {
		t.Fatalf("compacted at %d with entries from %d still to hand out: %v", last, commit+1, err)
	}
	n.drop = func(*pb.Message) bool { return false }
	for range 20 {
		ld.Tick()
		n.deliver()
	}
	if n.delivered[2] < last {
		t.Fatalf("the follower delivered %d of %d", n.delivered[2], last)
	}
	if err := fl.Compact(consensus.SnapshotRef{Index: last}); err != nil {
		t.Fatalf("compacting what was delivered: %v", err)
	}
	ld.Tick()
	n.deliver()
}
