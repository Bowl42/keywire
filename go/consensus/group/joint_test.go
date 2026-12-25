package group

import (
	"testing"
	"time"

	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/consensus"
)

// leavesJoint reports a kernel message carrying the entry by which raft
// leaves a joint configuration.
func leavesJoint(msg []byte) bool {
	if len(msg) < 17 || msg[0] != kindRaft {
		return false
	}
	m := &pb.Message{}
	if proto.Unmarshal(msg[17:], m) != nil {
		return false
	}
	for _, e := range m.GetEntries() {
		cc := &pb.ConfChangeV2{}
		if e.GetType() == pb.EntryConfChangeV2 && proto.Unmarshal(e.GetData(), cc) == nil && len(cc.GetChanges()) == 0 {
			return true
		}
	}
	return false
}

// Three voters becoming one is not done while raft still needs the
// outgoing majority: when that majority is cut off before the joint
// configuration is left, the change is not reported applied, and the
// remaining voter does not count itself the only one.
func TestAJointChangeIsNotDoneBeforeItIsLeft(t *testing.T) {
	n := threeMembers(t, false)
	ld := n.leader()
	l := ld.cfg.Self
	cut := false
	n.drop = func(from, to uint64, msg []byte) bool {
		if from == l && leavesJoint(msg) {
			cut = true
		}
		return cut && (from == l) != (to == l)
	}
	var cs []consensus.Change
	for _, id := range others(n, l) {
		cs = append(cs, consensus.Change{Node: id, Remove: true})
	}
	c, err := ld.ChangeMembers(n.joining(cs...)...)
	if err != nil {
		t.Fatal(err)
	}
	n.until(time.Minute, "the joint configuration is entered", func() bool { return cut })
	n.run(5 * time.Second)
	if isDone(c.Done()) && c.Err() == nil {
		t.Fatalf("a change reported applied before raft left the joint configuration: %v", ld.Members())
	}
	if len(ld.Members()) != 3 {
		t.Fatalf("the members while the outgoing voters still count: %v", ld.Members())
	}
	if age, ok := ld.StampAge(); ok && age == 0 {
		t.Fatal("the remaining voter counts itself the only one")
	}
}
