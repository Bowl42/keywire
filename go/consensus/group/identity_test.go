package group

import (
	"encoding/binary"
	"encoding/json"
	"testing"
	"time"

	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/consensus"
)

// raftFrom is m as Node from sends it to b in b's epoch.
func raftFrom(t *testing.T, b *Node, m *pb.Message) []byte {
	t.Helper()
	body, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	ep := b.Status().Epoch
	env := binary.BigEndian.AppendUint64(nil, ep.N)
	env = binary.BigEndian.AppendUint64(env, ep.Node)
	return envelope(kindRaft, append(env, body...))
}

// Demoting and then removing each peer in one joint change would leave
// both voting in the outgoing quorum but recorded as learners.
func TestDuplicateRaftIDsCannotGrantFreshness(t *testing.T) {
	n := newNet(t, nodeA, nodeB, laptop)
	n.form(voter(nodeA), voter(nodeB), voter(laptop))
	b := n.nodes[nodeB]
	if b.Fresh() {
		t.Fatal("fresh before receiving a stamp")
	}
	cc := &pb.ConfChangeV2{}
	for _, id := range []uint64{nodeA, laptop} {
		cc.Changes = append(cc.Changes,
			&pb.ConfChangeSingle{Type: pb.ConfChangeAddLearnerNode.Enum(), NodeId: new(id)},
			&pb.ConfChangeSingle{Type: pb.ConfChangeRemoveNode.Enum(), NodeId: new(id)})
		cc.Context = binary.BigEndian.AppendUint64(append(cc.Context, byte(consensus.Learner)), id)
		cc.Context = binary.BigEndian.AppendUint64(append(cc.Context, 0), id)
	}
	data, err := proto.Marshal(cc)
	if err != nil {
		t.Fatal(err)
	}
	term, index := b.Status().Term+1, b.Applied()+1
	b.Recv(nodeA, raftFrom(t, b, &pb.Message{
		Type: pb.MsgApp.Enum(), From: new(nodeA), To: new(nodeB), Term: new(term), Commit: new(index),
		Entries: []*pb.Entry{{Index: new(index), Term: new(term), Type: pb.EntryConfChangeV2.Enum(), Data: data}},
	}))
	age, ok := b.StampAge()
	if fresh := b.Fresh(); fresh || ok || !b.Stopped() {
		t.Fatalf("fresh=%v stamp=(%v,%v) stopped=%v members=%v", fresh, age, ok, b.Stopped(), b.Members())
	}
}

func heartbeat(from, to, term uint64) *pb.Message {
	return &pb.Message{Type: pb.MsgHeartbeat.Enum(), From: new(from), To: new(to), Term: new(term)}
}

// statusFrom is the status gossip of a member that follows leader in
// term, in b's epoch and configuration.
func statusFrom(t *testing.T, b *Node, leader, term uint64) []byte {
	t.Helper()
	body, err := json.Marshal(status{Epoch: b.Status().Epoch, Leader: leader, LeaderRaft: leader, Term: term, Conf: b.Status().Conf})
	if err != nil {
		t.Fatal(err)
	}
	return envelope(kindStatus, body)
}

// A member speaks only for itself and as its role allows. A leader's
// messages from a Node that is not a voter here, a stranger or a member
// known as a learner, are taken only once a voter of the configuration
// says it leads at that term: a higher term alone makes no one a leader.
func TestRaftOnlyAsTheSendersRoleAllows(t *testing.T) {
	n := threeMembers(t, true)
	b := n.nodes[nodeB]
	term := b.Status().Term
	const added uint64 = 9
	b.Recv(laptop, raftFrom(t, b, heartbeat(laptop, nodeB, term+5)))
	b.Recv(witness, raftFrom(t, b, heartbeat(nodeA, nodeB, term+5)))
	b.Recv(added, raftFrom(t, b, heartbeat(added, nodeB, term+5)))
	// Only a member's word counts, never the claimant's own.
	b.Recv(added, statusFrom(t, b, added, term+5))
	b.Recv(laptop, statusFrom(t, b, laptop, term+5))
	b.Recv(added, raftFrom(t, b, heartbeat(added, nodeB, term+5)))
	b.Recv(laptop, raftFrom(t, b, heartbeat(laptop, nodeB, term+5)))
	if got := b.Status().Term; got != term {
		t.Fatalf("term moved to %d on a heartbeat no member vouched for", got)
	}
	b.Recv(nodeA, statusFrom(t, b, added, term+5))
	b.Recv(added, raftFrom(t, b, heartbeat(added, nodeB, term+6)))
	if got := b.Status().Term; got != term {
		t.Fatalf("term moved to %d on a heartbeat of a term later than vouched for", got)
	}
	b.Recv(added, raftFrom(t, b, heartbeat(added, nodeB, term+5)))
	if got := b.Status(); got.Term != term+5 || got.Leader != added {
		t.Fatalf("a leader a member vouched for was not heard: %+v", got)
	}
}

// A membership change forwarded by another member is dropped: only the
// leader proposes one, after its kernel checked it. A Node that gossips
// its status is not made a member.
func TestNoMemberBypassesMembershipChecks(t *testing.T) {
	n := threeMembers(t, true)
	ld := n.leader()
	cc, err := proto.Marshal(&pb.ConfChangeV2{Changes: []*pb.ConfChangeSingle{{Type: pb.ConfChangeAddNode.Enum(), NodeId: new(uint64(9))}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, from := range []uint64{laptop, others(n, ld.cfg.Self)[0]} {
		prop := &pb.Message{Type: pb.MsgProp.Enum(), From: new(from), To: new(ld.cfg.Self),
			Entries: []*pb.Entry{{Type: pb.EntryConfChangeV2.Enum(), Data: cc}}}
		ld.Recv(from, raftFrom(t, ld, prop))
	}
	n.add(10)
	if err := n.nodes[10].Join(ld.Status().Epoch, append(ld.Members(), consensus.Member{ID: 10, Raft: 10, Role: consensus.Learner})); err != nil {
		t.Fatal(err)
	}
	n.run(5 * time.Second)
	for _, m := range n.leader().Members() {
		if m.ID == 9 || m.ID == 10 {
			t.Fatalf("%d became a member: %v", m.ID, n.leader().Members())
		}
	}
}
