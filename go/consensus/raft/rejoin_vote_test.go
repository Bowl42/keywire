package raft

import (
	"encoding/binary"
	"testing"

	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/consensus"
)

var rejoinEpoch = consensus.Epoch{N: 1, Node: 1}

var rejoinMembers = []consensus.Member{{ID: 1, Raft: 1, Role: consensus.Voter}, {ID: 2, Raft: 2, Role: consensus.Voter}, {ID: 3, Raft: 3, Role: consensus.Voter}}

// rejoinHost is member 2 of rejoinMembers, whose messages a test reads.
func rejoinHost(t *testing.T) (*pair, *pairHost) {
	n := &pair{t: t, drop: func(*pb.Message) bool { return false }, answered: map[uint64]int{}, delivered: map[uint64]uint64{}}
	return n, &pairHost{kernel: kernel{t: t, fs: newMemFS()}, n: n, id: 2}
}

// startAs starts member 2 on h's log, formatted for join when not zero.
func startAs(t *testing.T, h *pairHost, join uint64) *Plugin {
	p := New(h, LAN)
	p.openFS = func(string) fsys { return h.fs }
	if err := p.Start(consensus.Start{Self: 2, Epoch: rejoinEpoch, Members: rejoinMembers, Force: true, Join: join}); err != nil {
		t.Fatal(err)
	}
	return p
}

// granted asks p for from's vote, or pre-vote, at term and reports
// whether it was given.
func granted(t *testing.T, n *pair, p *Plugin, typ pb.MessageType, from, term uint64) bool {
	n.queue = nil
	body, err := proto.Marshal(&pb.Message{Type: typ.Enum(), From: new(from), To: new(uint64(2)), Term: new(term),
		LogTerm: new(uint64(1)), Index: new(uint64(10))})
	if err != nil {
		t.Fatal(err)
	}
	p.Recv(from, append(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, rejoinEpoch.N), rejoinEpoch.Node), body...))
	resp := pb.MsgVoteResp
	if typ == pb.MsgPreVote {
		resp = pb.MsgPreVoteResp
	}
	for _, s := range n.queue {
		m := &pb.Message{}
		if proto.Unmarshal(s.msg[16:], m) == nil && m.GetType() == resp && m.GetTo() == from && !m.GetReject() {
			return true
		}
	}
	return false
}

// A Node that voted in a term and forms the group again, in its own
// epoch and so under the same raft id, does not vote a second time in
// that term.
func TestANodeFormedAgainDoesNotVoteTwiceInATerm(t *testing.T) {
	n, h := rejoinHost(t)
	const term = 5
	p := startAs(t, h, 0)
	if !granted(t, n, p, pb.MsgVote, 1, term) {
		t.Fatal("no vote for the first candidate")
	}
	p.Stop()
	p = startAs(t, h, 0)
	if granted(t, n, p, pb.MsgVote, 3, term) {
		t.Fatalf("a Node formed again voted twice at term %d", term)
	}
	if s := p.Status(); s.Term < term {
		t.Fatalf("a Node formed again went back from term %d to %d", term, s.Term)
	}
}

// A Node that reached a high term in one epoch and joins another, led at
// a lower term, catches up: its old term is of another raft group.
func TestJoiningAnotherEpochAtAHigherOldTermCompletes(t *testing.T) {
	n, h := rejoinHost(t)
	p := startAs(t, h, 0)
	if !granted(t, n, p, pb.MsgVote, 1, 20) {
		t.Fatal("no vote at term 20")
	}
	p.Stop()
	other := consensus.Epoch{N: 2, Node: 1}
	members := []consensus.Member{{ID: 1, Raft: 1, Role: consensus.Voter}, {ID: 2, Raft: 7, Role: consensus.Learner}}
	n.ps, n.hosts = map[uint64]*Plugin{}, map[uint64]*pairHost{2: h}
	n.hosts[1] = &pairHost{kernel: kernel{t: t, fs: newMemFS()}, n: n, id: 1}
	for id, join := range map[uint64]uint64{1: 0, 2: 7} {
		p := New(n.hosts[id], LAN)
		p.openFS = func(string) fsys { return n.hosts[id].fs }
		if err := p.Start(consensus.Start{Self: id, Epoch: other, Members: members, Force: true, Join: join}); err != nil {
			t.Fatal(err)
		}
		n.ps[id] = p
	}
	n.queue = nil
	proposed := false
	for range 400 {
		n.ps[1].Tick()
		n.ps[2].Tick()
		n.deliver()
		if !proposed && n.ps[1].Status().Leads {
			if _, err := n.ps[1].Propose([]byte("e")); err != nil {
				t.Fatal(err)
			}
			proposed = true
		}
		if n.delivered[2] > 0 {
			return
		}
	}
	t.Fatalf("the joiner never caught up: leader at term %d, joiner at term %d", n.ps[1].Status().Term, n.ps[2].Status().Term)
}
