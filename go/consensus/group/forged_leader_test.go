package group

import (
	"testing"

	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/consensus"
)

// stranger is a Node of the Network outside the group: its own claims of
// a higher term are all it has.
const stranger uint64 = 9

func evil() testProposal {
	return testProposal{Op: "forged", Principal: "stranger", At: 1, Command: put("k", "evil")}
}

func confState(ms []consensus.Member) *pb.ConfState {
	cs := &pb.ConfState{}
	for _, m := range ms {
		if m.Role.Votes() {
			cs.Voters = append(cs.Voters, m.ID)
		} else {
			cs.Learners = append(cs.Learners, m.ID)
		}
	}
	return cs
}

// A Node outside the group that claims a higher term and sends a
// snapshot, self-consistent and served from its own blob, installs
// nothing: no member said it leads.
func TestAStrangersSnapshotIsNotInstalled(t *testing.T) {
	n := threeMembers(t, false)
	n.add(stranger)
	b := n.nodes[nodeB]
	ep, term := b.Status().Epoch, b.Status().Term
	m := newTestMachine(ep)
	m.Apply(1000, evil().Encode())
	d, err := n.nodes[stranger].snaps.put(m.Encode())
	if err != nil {
		t.Fatal(err)
	}
	ref := consensus.SnapshotRef{Epoch: ep, Index: 1000, Term: term + 1, Members: b.Members(), Digest: d}
	snap := &pb.Message{Type: pb.MsgSnap.Enum(), From: new(stranger), To: new(nodeB), Term: new(term + 1),
		Snapshot: &pb.Snapshot{Data: consensus.MarshalRef(ref),
			Metadata: &pb.SnapshotMetadata{Index: new(uint64(1000)), Term: new(term + 1), ConfState: confState(b.Members())}}}
	// The first sending fetches the blob; the second would install it.
	for range 2 {
		b.Recv(stranger, raftFrom(t, b, snap))
		b.Tick()
	}
	if b.Applied() >= 1000 || n.value(nodeB, "k") == "evil" {
		t.Fatalf("a stranger's snapshot was installed: applied %d", b.Applied())
	}
}

// A Node outside the group that claims a higher term, learns from a
// rejection where the log ends and appends a committed entry there,
// applies nothing.
func TestAStrangersAppendIsNotApplied(t *testing.T) {
	n := threeMembers(t, false)
	n.add(stranger)
	b := n.nodes[nodeB]
	term := b.Status().Term
	b.Recv(stranger, raftFrom(t, b, &pb.Message{Type: pb.MsgApp.Enum(), From: new(stranger), To: new(nodeB), Term: new(term + 1),
		Index: new(uint64(1 << 40)), LogTerm: new(uint64(1 << 40))}))
	for _, raw := range n.queues[[2]uint64{nodeB, stranger}] {
		r := &pb.Message{}
		if len(raw) < 17 || raw[0] != kindRaft || proto.Unmarshal(raw[17:], r) != nil || r.GetType() != pb.MsgAppResp || !r.GetReject() {
			continue
		}
		at := r.GetRejectHint()
		b.Recv(stranger, raftFrom(t, b, &pb.Message{Type: pb.MsgApp.Enum(), From: new(stranger), To: new(nodeB), Term: new(term + 1),
			Index: new(at), LogTerm: new(r.GetLogTerm()), Commit: new(at + 1),
			Entries: []*pb.Entry{{Index: new(at + 1), Term: new(term + 1), Type: pb.EntryNormal.Enum(), Data: evil().Encode()}}}))
	}
	if n.value(nodeB, "k") == "evil" {
		t.Fatal("a stranger's entry was applied")
	}
}
