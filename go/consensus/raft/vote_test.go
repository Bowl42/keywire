package raft

import (
	"encoding/binary"
	"testing"

	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/consensus"
)

// voter is a member that records the votes it answers.
type voter struct {
	kernel
	answers []*pb.Message
}

func (v *voter) Send(_ uint64, msg []byte) {
	m := &pb.Message{}
	if proto.Unmarshal(msg[16:], m) == nil && m.GetType() == pb.MsgVoteResp {
		v.answers = append(v.answers, m)
	}
}

// A vote given in a term is never given again in it to another
// candidate, even across a crash that loses all that was not synced.
func TestAVoteIsNeverGivenTwiceInATermAcrossACrash(t *testing.T) {
	ep := consensus.Epoch{N: 1, Node: 1}
	members := []consensus.Member{{ID: 1, Raft: 1, Role: consensus.Voter}, {ID: 2, Raft: 2, Role: consensus.Voter}, {ID: 3, Raft: 3, Role: consensus.Voter}}
	v := &voter{kernel: kernel{t: t, fs: newMemFS()}}
	start := func(force bool) {
		v.p = New(v, LAN)
		v.p.openFS = func(string) fsys { return v.fs }
		if err := v.p.Start(consensus.Start{Self: 1, Epoch: ep, Members: members, Force: force}); err != nil {
			t.Fatal(err)
		}
	}
	ask := func(from uint64) {
		body, err := proto.Marshal(&pb.Message{Type: pb.MsgVote.Enum(), From: new(from), To: new(uint64(1)), Term: new(uint64(5))})
		if err != nil {
			t.Fatal(err)
		}
		v.p.Recv(from, append(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, ep.N), ep.Node), body...))
	}
	start(true)
	ask(2)
	v.fs.crash()
	v.fs.reopen()
	start(false)
	ask(3)
	granted := 0
	for _, m := range v.answers {
		if !m.GetReject() {
			granted++
		}
	}
	if len(v.answers) != 2 || granted != 1 {
		t.Fatalf("answers %v: %d votes granted in one term", v.answers, granted)
	}
}
