package raft

import (
	"testing"

	pb "go.etcd.io/raft/v3/raftpb"
)

// A committed configuration change that does not name the role and Node
// of the member it adds stops the plugin: it is not taken as a voter of
// the same id.
func TestAChangeWithoutItsContextIsRefused(t *testing.T) {
	k := &kernel{t: t, fs: newMemFS()}
	if err := k.start(true); err != nil || !k.lead() {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(k.p.Stop)
	cc := &pb.ConfChangeV2{Changes: []*pb.ConfChangeSingle{{Type: pb.ConfChangeAddNode.Enum(), NodeId: new(uint64(5))}}}
	if err := k.p.rn.ProposeConfChange(cc); err != nil {
		t.Fatal(err)
	}
	k.p.process()
	for _, m := range k.p.Members() {
		if m.Raft == 5 {
			t.Fatalf("a change without its context applied: %v", m)
		}
	}
	if !k.failed {
		t.Fatal("a change without its context went unreported")
	}
}
