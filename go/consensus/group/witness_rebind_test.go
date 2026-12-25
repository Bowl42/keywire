package group

import (
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"testing"
	"time"

	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/consensus"
)

// A witness receiving a committed ConfChangeV2 from an accepted leader
// that keeps the witness's raft id X while rebinding it in the 9-byte
// context to Voter + an unused Node D must stop rather than persist the
// rebinding and bypass asWitness.
func TestAWitnessRefusesACommittedConfChangeRebindingItsRaftID(t *testing.T) {
	n := newNet(t, nodeA, nodeB)
	w := n.addWitness(witness, 0)
	ms := []consensus.Member{voter(nodeA), voter(nodeB), member(witness, consensus.Witness)}
	n.form(ms...)
	n.until(time.Minute, "a voter leads", func() bool { return n.ready() == n.nodes[nodeA] || n.ready() == n.nodes[nodeB] })
	lead := n.ready()
	n.mustPut(lead.ID(), "k", "v")
	n.until(time.Minute, "witness catches up", func() bool { return w.Applied() >= lead.Applied() })

	st := w.Status()
	leadSt := lead.Status()
	const unusedNode uint64 = 99
	cc := &pb.ConfChangeV2{
		Changes: []*pb.ConfChangeSingle{{Type: pb.ConfChangeAddNode.Enum(), NodeId: new(st.Raft)}},
		Context: binary.BigEndian.AppendUint64([]byte{byte(consensus.Voter)}, unusedNode),
	}
	ccData, err := proto.Marshal(cc)
	if err != nil {
		t.Fatal(err)
	}
	prevIdx := w.Applied()
	nextIdx := prevIdx + 1
	msg, err := proto.Marshal(&pb.Message{
		Type:    pb.MsgApp.Enum(),
		From:    new(leadSt.Raft),
		To:      new(st.Raft),
		Term:    new(leadSt.Term),
		Index:   new(prevIdx),
		LogTerm: new(leadSt.Term),
		Commit:  new(nextIdx),
		Entries: []*pb.Entry{{
			Index: new(nextIdx),
			Term:  new(leadSt.Term),
			Type:  pb.EntryConfChangeV2.Enum(),
			Data:  ccData,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	env := binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, st.Epoch.N), st.Epoch.Node)
	w.Recv(lead.ID(), envelope(kindRaft, append(env, msg...)))

	if !w.Stopped() {
		t.Fatalf("witness did not stop after forged conf change rebinding raft id %d to node %d: members=%v", st.Raft, unusedNode, w.Members())
	}

	// Reopening from the WAL must still hold the witness's original
	// binding (never the forged Voter/unusedNode), and replaying the
	// committed forged entry on tick stops the restarted witness again.
	n.crash(witness)
	delete(n.down, witness)
	restarted, err := New(context.Background(), n.cfgs[witness])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Stop)
	if err := restarted.Start(); err != nil {
		t.Fatalf("restart witness: %v", err)
	}
	if !slices.Contains(restarted.Members(), consensus.Member{ID: witness, Raft: st.Raft, Role: consensus.Witness}) {
		t.Fatalf("restarted witness WAL mutated to %v", restarted.Members())
	}
	// Defense-in-depth: asWitness also refuses any configuration binding
	// this witness's raft id to another Node even if this Node's id is absent.
	if err := restarted.asWitness([]consensus.Member{{ID: unusedNode, Raft: st.Raft, Role: consensus.Voter}}, true); !errors.Is(err, ErrWitnessRole) {
		t.Fatalf("asWitness accepted self raft id %d bound to node %d: %v", st.Raft, unusedNode, err)
	}
	restarted.Tick()
	if !restarted.Stopped() {
		t.Fatalf("restarted witness applied forged conf change: members=%v", restarted.Members())
	}
}
