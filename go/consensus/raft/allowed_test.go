package raft

import (
	"encoding/binary"
	"testing"

	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"
)

// A learner's message at a higher term is dropped, an answer or a
// proposal: one learner cannot keep forcing the leader down.
func TestALearnerNeverMovesTheLeadersTerm(t *testing.T) {
	k := &kernel{t: t, fs: newMemFS()}
	if err := k.start(true); err != nil {
		t.Fatal(err)
	}
	k.lead()
	term := k.p.Status().Term
	for _, typ := range []pb.MessageType{pb.MsgHeartbeatResp, pb.MsgAppResp, pb.MsgReadIndex, pb.MsgProp} {
		body, err := proto.Marshal(&pb.Message{Type: typ.Enum(), From: new(uint64(2)), To: new(uint64(1)), Term: new(term + 5),
			Entries: []*pb.Entry{{Data: []byte("x")}}})
		if err != nil {
			t.Fatal(err)
		}
		k.p.Recv(2, append(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, 1), 1), body...))
		if s := k.p.Status(); !s.Leads || s.Term != term {
			t.Fatalf("after a learner's %v at term %d: leads %v at term %d", typ, term+5, s.Leads, s.Term)
		}
	}
}
