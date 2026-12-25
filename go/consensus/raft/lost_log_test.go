package raft

import (
	"encoding/binary"
	"testing"

	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/consensus"
)

// A leader committing past the end of this member's log, as one does to
// a member whose log lost entries it had acknowledged, stops the member
// with ErrLostState; raft would panic.
func TestAHeartbeatPastTheLogStopsTheMember(t *testing.T) {
	ep := consensus.Epoch{N: 1, Node: 1}
	k := &kernel{t: t, fs: newMemFS()}
	k.p = New(k, LAN)
	k.p.openFS = func(string) fsys { return k.fs }
	ms := []consensus.Member{{ID: 1, Raft: 1, Role: consensus.Voter}, {ID: 2, Raft: 2, Role: consensus.Voter}}
	if err := k.p.Start(consensus.Start{Self: 2, Epoch: ep, Members: ms, Force: true}); err != nil {
		t.Fatal(err)
	}
	hb := &pb.Message{Type: pb.MsgHeartbeat.Enum(), From: new(uint64(1)), To: new(uint64(2)), Term: new(uint64(1)), Commit: new(uint64(13))}
	b, err := proto.Marshal(hb)
	if err != nil {
		t.Fatal(err)
	}
	k.p.Recv(1, append(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, ep.N), ep.Node), b...))
	if !k.failed || k.p.running() {
		t.Fatal("a member whose log lost committed entries goes on")
	}
}
