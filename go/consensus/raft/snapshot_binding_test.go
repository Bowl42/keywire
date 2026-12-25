package raft

import (
	"encoding/binary"
	"testing"

	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/consensus"
)

// A snapshot that binds this member's raft id to another Node, and does
// not name this Node, is neither fetched nor installed: raft ids match
// raft's configuration, but the binding the log would keep is wrong.
func TestASnapshotRebindingThisMembersRaftIDIsRefused(t *testing.T) {
	ep := consensus.Epoch{N: 1, Node: 1}
	k := &kernel{t: t, fs: newMemFS()}
	k.p = New(k, LAN)
	k.p.openFS = func(string) fsys { return k.fs }
	ms := []consensus.Member{{ID: 1, Raft: 1, Role: consensus.Voter}, {ID: 2, Raft: 2, Role: consensus.Voter}}
	if err := k.p.Start(consensus.Start{Self: 2, Epoch: ep, Members: ms, Force: true}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.p.Stop)
	ref := consensus.SnapshotRef{Epoch: ep, Index: 20, Term: 1,
		Members: []consensus.Member{{ID: 1, Raft: 1, Role: consensus.Voter}, {ID: 9, Raft: 2, Role: consensus.Voter}}}
	snap := &pb.Snapshot{Data: consensus.MarshalRef(ref), Metadata: &pb.SnapshotMetadata{Index: new(uint64(20)), Term: new(uint64(1)),
		ConfState: &pb.ConfState{Voters: []uint64{1, 2}}}}
	b, err := proto.Marshal(&pb.Message{Type: pb.MsgSnap.Enum(), From: new(uint64(1)), To: new(uint64(2)), Term: new(uint64(1)), Snapshot: snap})
	if err != nil {
		t.Fatal(err)
	}
	k.p.Recv(1, append(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, ep.N), ep.Node), b...))
	if len(k.installed) > 0 {
		t.Fatalf("installed a snapshot binding this member's raft id to another Node: %v", k.installed)
	}
}
