package group

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/consensus"
)

// askVote has Node from, under raft id raft, ask Node to's member under
// raft id at, in epoch ep, for its vote at term, and reports whether it
// was given: what to sent from is read off the transport and dropped.
func (n *net) askVote(ep consensus.Epoch, from, raft, to, at, term uint64) bool {
	n.t.Helper()
	body, err := proto.Marshal(&pb.Message{Type: pb.MsgVote.Enum(), From: new(raft), To: new(at), Term: new(term),
		LogTerm: new(uint64(1 << 20)), Index: new(uint64(1 << 20))})
	if err != nil {
		n.t.Fatal(err)
	}
	env := binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, ep.N), ep.Node)
	n.nodes[to].Recv(from, envelope(kindRaft, append(env, body...)))
	k := [2]uint64{to, from}
	sent := n.queues[k]
	delete(n.queues, k)
	for _, s := range sent {
		m := &pb.Message{}
		if len(s) > 17 && s[0] == kindRaft && proto.Unmarshal(s[17:], m) == nil &&
			m.GetType() == pb.MsgVoteResp && m.GetTo() == raft && m.GetTerm() == term && !m.GetReject() {
			return true
		}
	}
	return false
}

// removeLog loses Node id's log, its store kept.
func (n *net) removeLog(id uint64) {
	n.t.Helper()
	wals, err := filepath.Glob(filepath.Join(n.cfgs[id].Dir, "*.wal"))
	if err != nil || len(wals) == 0 {
		n.t.Fatalf("no log to lose: %v", err)
	}
	for _, w := range wals {
		if err := os.Remove(w); err != nil {
			n.t.Fatal(err)
		}
	}
}

// A Node whose join lost its log, the join recorded, resumes the join
// under a new raft id: under the one it voted with, an empty log would
// vote again in the same term.
func TestAJoinThatLostItsLogDoesNotVoteTwice(t *testing.T) {
	const term = 5
	n := newNet(t, nodeA, nodeB, witness, laptop)
	ep := consensus.Epoch{N: 1, Node: nodeA}
	list := []consensus.Member{{ID: nodeA, Raft: 101, Role: consensus.Voter}, {ID: witness, Raft: 103, Role: consensus.Voter},
		{ID: laptop, Raft: 104, Role: consensus.Voter}, member(nodeB, consensus.Learner)}
	if err := n.nodes[nodeB].Join(ep, list); err != nil {
		t.Fatal(err)
	}
	drew := n.nodes[nodeB].Status().Raft
	if !n.askVote(ep, nodeA, 101, nodeB, drew, term) {
		t.Fatal("no vote for the first candidate")
	}
	n.crash(nodeB)
	n.removeLog(nodeB)
	n.restart(nodeB)
	if n.askVote(ep, laptop, 104, nodeB, drew, term) {
		t.Fatalf("a join that lost its log voted twice at term %d under raft id %d", term, drew)
	}
	if n.nodes[nodeB].Status().Raft == drew {
		t.Fatal("a join that lost its log resumed under the raft id it voted with")
	}
}
