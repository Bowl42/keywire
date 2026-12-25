package raft

import (
	"encoding/binary"
	"testing"

	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/consensus"
)

// A snapshot whose ref names another index, term or configuration than
// raft's metadata is refused before raft or the kernel installs it.
func TestASnapshotRefMustMatchRaftsMetadata(t *testing.T) {
	ep := consensus.Epoch{N: 1, Node: 1}
	members := []consensus.Member{{ID: 1, Raft: 1, Role: consensus.Voter}, {ID: 2, Raft: 2, Role: consensus.Learner}}
	good := consensus.SnapshotRef{Epoch: ep, Index: 10, Term: 2, Members: members}
	for name, bad := range map[string]func(*consensus.SnapshotRef, *pb.ConfState){
		"another index": func(r *consensus.SnapshotRef, _ *pb.ConfState) { r.Index++ },
		"another term":  func(r *consensus.SnapshotRef, _ *pb.ConfState) { r.Term++ },
		"another configuration": func(r *consensus.SnapshotRef, _ *pb.ConfState) {
			r.Members = []consensus.Member{{ID: 1, Raft: 1, Role: consensus.Voter}, {ID: 2, Raft: 2, Role: consensus.Voter}}
		},
		"a member twice": func(_ *consensus.SnapshotRef, cs *pb.ConfState) { cs.Learners = []uint64{2, 2} },
		"leaving a joint configuration it is not in": func(_ *consensus.SnapshotRef, cs *pb.ConfState) {
			cs.AutoLeave = new(true)
		},
		"none": func(*consensus.SnapshotRef, *pb.ConfState) {},
	} {
		k := &kernel{t: t, fs: newMemFS()}
		k.p = New(k, LAN)
		k.p.openFS = func(string) fsys { return k.fs }
		if err := k.p.Start(consensus.Start{Self: 2, Epoch: ep, Members: members, Force: true}); err != nil {
			t.Fatal(err)
		}
		ref := good
		cs := &pb.ConfState{Voters: []uint64{1}, Learners: []uint64{2}}
		bad(&ref, cs)
		snap := &pb.Snapshot{Data: consensus.MarshalRef(ref), Metadata: &pb.SnapshotMetadata{Index: new(uint64(10)), Term: new(uint64(2)),
			ConfState: cs}}
		body, err := proto.Marshal(&pb.Message{Type: pb.MsgSnap.Enum(), From: new(uint64(1)), To: new(uint64(2)), Term: new(uint64(2)), Snapshot: snap})
		if err != nil {
			t.Fatal(err)
		}
		msg := binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, ep.N), ep.Node)
		k.p.Recv(1, append(msg, body...))
		if installed := len(k.installed) > 0; installed != (name == "none") {
			t.Fatalf("%s: installed %v", name, k.installed)
		}
	}
}
