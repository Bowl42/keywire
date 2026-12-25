package raft

import (
	"encoding/binary"
	"testing"

	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/consensus"
)

// A Node that left the group and joins it again is a member raft never
// knew: a peer whose configuration still names it under the raft id it
// held before cannot have its vote, whatever its log or its term now.
// Member 2 formed the group, joins it again as a learner, takes the
// leader's first entry and waits out the leader's lease; a peer then
// asks it for a vote under its old raft id.
func TestARejoinedNodeIsNotItsOldRaftID(t *testing.T) {
	other := consensus.Epoch{N: 2, Node: 9}
	for _, tc := range []struct {
		name string
		// before is what member 2 went through after forming the group.
		before func(t *testing.T, n *pair, h *pairHost)
		// from and term ask for the vote.
		from, term uint64
	}{
		{"for a peer with the configuration it left", func(*testing.T, *pair, *pairHost) {}, 1, 6},
		{"after joining another epoch, in a term it voted in", func(t *testing.T, n *pair, h *pairHost) {
			voteAt5(t, n, h)
			p := New(h, LAN)
			p.openFS = func(string) fsys { return h.fs }
			ms := []consensus.Member{{ID: 9, Raft: 9, Role: consensus.Voter}, {ID: 2, Raft: 2, Role: consensus.Learner}}
			if err := p.Start(consensus.Start{Self: 2, Epoch: other, Members: ms, Force: true, Join: 11}); err != nil {
				t.Fatal(err)
			}
			p.Stop()
		}, 3, 5},
		{"after losing its data, in a term it voted in", func(t *testing.T, n *pair, h *pairHost) {
			voteAt5(t, n, h)
			h.fs = newMemFS()
		}, 3, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, h := rejoinHost(t)
			startAs(t, h, 0).Stop()
			tc.before(t, n, h)
			p := New(h, LAN)
			p.openFS = func(string) fsys { return h.fs }
			ms := []consensus.Member{{ID: 1, Raft: 1, Role: consensus.Voter}, {ID: 2, Raft: 2, Role: consensus.Learner}, {ID: 3, Raft: 3, Role: consensus.Voter}}
			if err := p.Start(consensus.Start{Self: 2, Epoch: rejoinEpoch, Members: ms, Force: true, Join: 13}); err != nil {
				t.Fatal(err)
			}
			app, err := proto.Marshal(&pb.Message{Type: pb.MsgApp.Enum(), From: new(uint64(3)), To: new(p.self), Term: new(uint64(4)),
				LogTerm: new(uint64(0)), Index: new(uint64(0)), Entries: []*pb.Entry{{Index: new(uint64(1)), Term: new(uint64(4))}}})
			if err != nil {
				t.Fatal(err)
			}
			p.Recv(3, append(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, rejoinEpoch.N), rejoinEpoch.Node), app...))
			if last, _ := p.st.LastIndex(); last != 1 {
				t.Fatalf("the leader's entry did not arrive: last index %d", last)
			}
			for range 2 * LAN.Election {
				p.Tick()
			}
			if grantedAt(t, n, p, tc.from, tc.term) {
				t.Fatalf("a rejoined Node voted at term %d under its old raft id", tc.term)
			}
		})
	}
}

// voteAt5 has member 2, under its old raft id, vote for member 1 at
// term 5.
func voteAt5(t *testing.T, n *pair, h *pairHost) {
	p := startAs(t, h, 0)
	if !granted(t, n, p, pb.MsgVote, 1, 5) {
		t.Fatal("no vote at term 5")
	}
	p.Stop()
}

// grantedAt asks p, under member 2's old raft id, for from's vote at
// term, from a log as long as the one it took, and reports whether it
// was given.
func grantedAt(t *testing.T, n *pair, p *Plugin, from, term uint64) bool {
	n.queue = nil
	body, err := proto.Marshal(&pb.Message{Type: pb.MsgVote.Enum(), From: new(from), To: new(uint64(2)), Term: new(term),
		LogTerm: new(uint64(4)), Index: new(uint64(1))})
	if err != nil {
		t.Fatal(err)
	}
	p.Recv(from, append(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, rejoinEpoch.N), rejoinEpoch.Node), body...))
	for _, s := range n.queue {
		m := &pb.Message{}
		if proto.Unmarshal(s.msg[16:], m) == nil && m.GetType() == pb.MsgVoteResp && m.GetTo() == from && !m.GetReject() {
			return true
		}
	}
	return false
}
