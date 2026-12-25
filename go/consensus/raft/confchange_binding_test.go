package raft

import (
	"encoding/binary"
	"slices"
	"testing"

	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/consensus"
)

func confChangeCtx(items ...struct {
	role consensus.Role
	node uint64
}) []byte {
	var ctx []byte
	for _, it := range items {
		ctx = binary.BigEndian.AppendUint64(append(ctx, byte(it.role)), it.node)
	}
	return ctx
}

// deliverConfChange sends a committed EntryConfChangeV2 via MsgApp from
// an accepted leader, bypassing Plugin.Change proposal checks.
func deliverConfChange(t *testing.T, p *Plugin, ep consensus.Epoch, fromNode, fromRaft, toRaft, term, prevIdx, prevTerm uint64, cc *pb.ConfChangeV2) {
	t.Helper()
	data, err := proto.Marshal(cc)
	if err != nil {
		t.Fatal(err)
	}
	idx := prevIdx + 1
	msg, err := proto.Marshal(&pb.Message{
		Type:    pb.MsgApp.Enum(),
		From:    new(fromRaft),
		To:      new(toRaft),
		Term:    new(term),
		Index:   new(prevIdx),
		LogTerm: new(prevTerm),
		Commit:  new(idx),
		Entries: []*pb.Entry{{
			Index: new(idx),
			Term:  new(term),
			Type:  pb.EntryConfChangeV2.Enum(),
			Data:  data,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	env := binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, ep.N), ep.Node)
	p.Recv(fromNode, append(env, msg...))
}

// A committed ConfChangeV2 arriving via an accepted leader's MsgApp
// (bypassing Plugin.Change) must not rebind an existing raft id to
// another Node, violate this member's (raft id, Node) pair, or carry a
// mismatched role/type. It must fail before ApplyConfChange, applyRoles,
// and WAL persistence.
func TestCommittedConfChangeRefusesRebindingAndBadPairs(t *testing.T) {
	ep := consensus.Epoch{N: 1, Node: 1}
	baseMembers := []consensus.Member{
		{ID: 1, Raft: 10, Role: consensus.Voter},
		{ID: 2, Raft: 20, Role: consensus.Voter},
		{ID: 3, Raft: 30, Role: consensus.Witness},
	}

	for _, tc := range []struct {
		name string
		self uint64
		cc   *pb.ConfChangeV2
	}{
		{
			name: "rebind witness self raft id to unused node as voter",
			self: 3,
			cc: &pb.ConfChangeV2{
				Changes: []*pb.ConfChangeSingle{{Type: pb.ConfChangeAddNode.Enum(), NodeId: new(uint64(30))}},
				Context: confChangeCtx(struct {
					role consensus.Role
					node uint64
				}{consensus.Voter, 99}),
			},
		},
		{
			name: "rebind another member's existing raft id",
			self: 2,
			cc: &pb.ConfChangeV2{
				Changes: []*pb.ConfChangeSingle{{Type: pb.ConfChangeAddNode.Enum(), NodeId: new(uint64(30))}},
				Context: confChangeCtx(struct {
					role consensus.Role
					node uint64
				}{consensus.Voter, 99}),
			},
		},
		{
			name: "bind a second raft id to this node",
			self: 3,
			cc: &pb.ConfChangeV2{
				Changes: []*pb.ConfChangeSingle{{Type: pb.ConfChangeAddLearnerNode.Enum(), NodeId: new(uint64(77))}},
				Context: confChangeCtx(struct {
					role consensus.Role
					node uint64
				}{consensus.Learner, 3}),
			},
		},
		{
			name: "remove and rebind existing raft id in one change",
			self: 3,
			cc: &pb.ConfChangeV2{
				Changes: []*pb.ConfChangeSingle{
					{Type: pb.ConfChangeRemoveNode.Enum(), NodeId: new(uint64(30))},
					{Type: pb.ConfChangeAddNode.Enum(), NodeId: new(uint64(30))},
				},
				Context: confChangeCtx(
					struct {
						role consensus.Role
						node uint64
					}{0, 3},
					struct {
						role consensus.Role
						node uint64
					}{consensus.Voter, 99},
				),
			},
		},
		{
			name: "role does not match change type",
			self: 2,
			cc: &pb.ConfChangeV2{
				Changes: []*pb.ConfChangeSingle{{Type: pb.ConfChangeAddLearnerNode.Enum(), NodeId: new(uint64(77))}},
				Context: confChangeCtx(struct {
					role consensus.Role
					node uint64
				}{consensus.Voter, 99}),
			},
		},
		{
			name: "update node change type refused",
			self: 3,
			cc: &pb.ConfChangeV2{
				Changes: []*pb.ConfChangeSingle{{Type: pb.ConfChangeUpdateNode.Enum(), NodeId: new(uint64(30))}},
				Context: confChangeCtx(struct {
					role consensus.Role
					node uint64
				}{consensus.Voter, 99}),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := &kernel{t: t, fs: newMemFS()}
			k.p = New(k, LAN)
			t.Cleanup(k.p.Stop)
			k.p.openFS = func(string) fsys { return k.fs }
			if err := k.p.Start(consensus.Start{Self: tc.self, Epoch: ep, Members: baseMembers, Force: true}); err != nil {
				t.Fatal(err)
			}
			selfRaft := k.p.self
			deliverConfChange(t, k.p, ep, 1, 10, selfRaft, 1, 0, 0, tc.cc)
			if !k.failed || k.p.running() {
				t.Fatalf("forged conf change was not refused: failed=%v running=%v members=%v", k.failed, k.p.running(), k.p.Members())
			}
			if !slices.Contains(k.p.Members(), consensus.Member{ID: 3, Raft: 30, Role: consensus.Witness}) {
				t.Fatalf("in-memory binding was mutated before failing: %v", k.p.Members())
			}
			// Reopening the WAL must not hold any persisted rebinding.
			st, ok, err := openStore(k.fs)
			if err != nil || !ok {
				t.Fatalf("openStore: ok=%v err=%v", ok, err)
			}
			defer st.wal.close()
			if st.nodes[30] != 3 || st.roles[30] != consensus.Witness {
				t.Fatalf("WAL persisted mutated binding for raft 30: node=%d role=%v", st.nodes[30], st.roles[30])
			}
		})
	}
}

// Even after this member's raft id is removed from the configuration,
// a later committed ConfChangeV2 rebinding this member's raft id to
// another Node is refused by the self pair check.
func TestCommittedConfChangeRefusesRebindingSelfAfterRemoval(t *testing.T) {
	ep := consensus.Epoch{N: 1, Node: 1}
	baseMembers := []consensus.Member{
		{ID: 1, Raft: 10, Role: consensus.Voter},
		{ID: 2, Raft: 20, Role: consensus.Voter},
		{ID: 3, Raft: 30, Role: consensus.Learner},
	}
	k := &kernel{t: t, fs: newMemFS()}
	k.p = New(k, LAN)
	t.Cleanup(k.p.Stop)
	k.p.openFS = func(string) fsys { return k.fs }
	if err := k.p.Start(consensus.Start{Self: 3, Epoch: ep, Members: baseMembers, Force: true}); err != nil {
		t.Fatal(err)
	}
	// Remove learner 30 (single-step, non-joint).
	remove := &pb.ConfChangeV2{
		Changes: []*pb.ConfChangeSingle{{Type: pb.ConfChangeRemoveNode.Enum(), NodeId: new(uint64(30))}},
		Context: confChangeCtx(struct {
			role consensus.Role
			node uint64
		}{0, 3}),
	}
	deliverConfChange(t, k.p, ep, 1, 10, 30, 1, 0, 0, remove)
	if k.failed || !k.p.running() {
		t.Fatalf("legitimate removal failed: failed=%v running=%v", k.failed, k.p.running())
	}
	// Now attempt to bind raft id 30 (p.self) to another Node 99.
	rebind := &pb.ConfChangeV2{
		Changes: []*pb.ConfChangeSingle{{Type: pb.ConfChangeAddNode.Enum(), NodeId: new(uint64(30))}},
		Context: confChangeCtx(struct {
			role consensus.Role
			node uint64
		}{consensus.Voter, 99}),
	}
	deliverConfChange(t, k.p, ep, 1, 10, 30, 1, 1, 1, rebind)
	if !k.failed || k.p.running() {
		t.Fatalf("rebinding self raft id after removal was accepted: failed=%v running=%v members=%v", k.failed, k.p.running(), k.p.Members())
	}
}

// Legitimate committed ConfChangeV2 entries (add learner, re-stage
// learner under a new raft id, promote learner, demote voter with joint
// auto-leave, promote staged witness, remove member) continue to apply.
func TestCommittedConfChangeAcceptsLegitimateChanges(t *testing.T) {
	ep := consensus.Epoch{N: 1, Node: 1}
	baseMembers := []consensus.Member{
		{ID: 1, Raft: 10, Role: consensus.Voter},
		{ID: 2, Raft: 20, Role: consensus.Voter},
		{ID: 3, Raft: 30, Role: consensus.Voter},
	}
	k := &kernel{t: t, fs: newMemFS()}
	k.p = New(k, LAN)
	t.Cleanup(k.p.Stop)
	k.p.openFS = func(string) fsys { return k.fs }
	if err := k.p.Start(consensus.Start{Self: 2, Epoch: ep, Members: baseMembers, Force: true}); err != nil {
		t.Fatal(err)
	}
	var idx uint64
	step := func(name string, cc *pb.ConfChangeV2) {
		t.Helper()
		deliverConfChange(t, k.p, ep, 1, 10, 20, 1, idx, min(idx, 1), cc)
		if k.failed || !k.p.running() {
			t.Fatalf("%s: unexpectedly failed: members=%v", name, k.p.Members())
		}
		idx++
	}

	// 1. Add new learner (Node 4 under raft id 40).
	step("add learner", &pb.ConfChangeV2{
		Changes: []*pb.ConfChangeSingle{{Type: pb.ConfChangeAddLearnerNode.Enum(), NodeId: new(uint64(40))}},
		Context: confChangeCtx(struct {
			role consensus.Role
			node uint64
		}{consensus.Learner, 4}),
	})
	if !slices.Contains(k.p.Members(), consensus.Member{ID: 4, Raft: 40, Role: consensus.Learner}) {
		t.Fatalf("learner not added: %v", k.p.Members())
	}

	// 2. Re-stage learner (Node 4 from raft id 40 to 41 in one change),
	// followed by etcd raft's auto-leave of the joint transition.
	step("restage learner", &pb.ConfChangeV2{
		Changes: []*pb.ConfChangeSingle{
			{Type: pb.ConfChangeRemoveNode.Enum(), NodeId: new(uint64(40))},
			{Type: pb.ConfChangeAddLearnerNode.Enum(), NodeId: new(uint64(41))},
		},
		Context: confChangeCtx(
			struct {
				role consensus.Role
				node uint64
			}{0, 4},
			struct {
				role consensus.Role
				node uint64
			}{consensus.Learner, 4},
		),
	})
	if !k.p.joint() || !k.p.st.conf.GetAutoLeave() {
		t.Fatal("restaging did not enter an auto-leave configuration")
	}
	if _, bound := k.p.st.nodes[40]; bound || k.p.st.nodes[41] != 4 || k.p.st.roles[41] != consensus.Learner {
		t.Fatalf("wrong learner bindings during joint restaging: %v", k.p.Members())
	}
	step("leave joint after restage", &pb.ConfChangeV2{})
	if k.p.joint() || k.p.st.conf.GetAutoLeave() || k.p.st.confIndex != idx {
		t.Fatalf("auto-leave did not complete at %d: %v", idx, k.p.st.conf)
	}
	if !slices.Contains(k.p.Members(), consensus.Member{ID: 4, Raft: 41, Role: consensus.Learner}) {
		t.Fatalf("learner not restaged: %v", k.p.Members())
	}

	// 3. Promote learner (Node 4 under raft id 41 to Voter).
	step("promote learner", &pb.ConfChangeV2{
		Changes: []*pb.ConfChangeSingle{{Type: pb.ConfChangeAddNode.Enum(), NodeId: new(uint64(41))}},
		Context: confChangeCtx(struct {
			role consensus.Role
			node uint64
		}{consensus.Voter, 4}),
	})
	if !slices.Contains(k.p.Members(), consensus.Member{ID: 4, Raft: 41, Role: consensus.Voter}) {
		t.Fatalf("learner not promoted: %v", k.p.Members())
	}

	// 4. Joint change: demote self (Node 2, raft 20 -> Learner) and remove Node 4 (raft 41), then auto-leave.
	step("joint demote self and remove voter", &pb.ConfChangeV2{
		Transition: pb.ConfChangeTransitionJointExplicit.Enum(),
		Changes: []*pb.ConfChangeSingle{
			{Type: pb.ConfChangeAddLearnerNode.Enum(), NodeId: new(uint64(20))},
			{Type: pb.ConfChangeRemoveNode.Enum(), NodeId: new(uint64(41))},
		},
		Context: confChangeCtx(
			struct {
				role consensus.Role
				node uint64
			}{consensus.Learner, 2},
			struct {
				role consensus.Role
				node uint64
			}{0, 4},
		),
	})
	step("leave joint", &pb.ConfChangeV2{})
	if !slices.Contains(k.p.Members(), consensus.Member{ID: 2, Raft: 20, Role: consensus.Learner}) {
		t.Fatalf("self not demoted after leaving joint: %v", k.p.Members())
	}

	// 5. Stage and promote a witness (Node 5 under raft id 50).
	step("stage witness", &pb.ConfChangeV2{
		Changes: []*pb.ConfChangeSingle{{Type: pb.ConfChangeAddLearnerNode.Enum(), NodeId: new(uint64(50))}},
		Context: confChangeCtx(struct {
			role consensus.Role
			node uint64
		}{consensus.StagedWitness, 5}),
	})
	step("promote witness", &pb.ConfChangeV2{
		Changes: []*pb.ConfChangeSingle{{Type: pb.ConfChangeAddNode.Enum(), NodeId: new(uint64(50))}},
		Context: confChangeCtx(struct {
			role consensus.Role
			node uint64
		}{consensus.Witness, 5}),
	})
	if !slices.Contains(k.p.Members(), consensus.Member{ID: 5, Raft: 50, Role: consensus.Witness}) {
		t.Fatalf("witness not promoted: %v", k.p.Members())
	}
}
