package raft

import (
	"encoding/binary"
	"maps"
	"slices"
	"testing"

	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/consensus"
)

func cloneMeta(m meta) (conf *pb.ConfState, nodes map[uint64]uint64, roles map[uint64]consensus.Role, confIndex uint64) {
	return proto.Clone(m.conf).(*pb.ConfState), maps.Clone(m.nodes), maps.Clone(m.roles), m.confIndex
}

func assertMetaEqual(t *testing.T, where string, got meta, wantConf *pb.ConfState, wantNodes map[uint64]uint64, wantRoles map[uint64]consensus.Role, wantConfIndex uint64) {
	t.Helper()
	if got.confIndex != wantConfIndex {
		t.Fatalf("%s: confIndex = %d; want %d", where, got.confIndex, wantConfIndex)
	}
	if !proto.Equal(got.conf, wantConf) {
		t.Fatalf("%s: conf = %v; want %v", where, got.conf, wantConf)
	}
	if !maps.Equal(got.nodes, wantNodes) {
		t.Fatalf("%s: nodes = %v; want %v", where, got.nodes, wantNodes)
	}
	if !maps.Equal(got.roles, wantRoles) {
		t.Fatalf("%s: roles = %v; want %v", where, got.roles, wantRoles)
	}
}

// Invalid committed ConfChangeV2 transitions (empty LeaveJoint outside
// joint, entering joint or applying a simple change while already joint,
// removing or demoting the last voter, unknown transition enum) must
// stop via the normal p.fail path before ApplyConfChange rather than
// panicking inside etcd raft, keep full ConfState/bindings/confIndex
// unchanged in memory and WAL, and replay safely after restart.
func TestCommittedConfChangeRefusesInvalidTransitions(t *testing.T) {
	ep := consensus.Epoch{N: 1, Node: 1}
	threeVoters := []consensus.Member{
		{ID: 1, Raft: 10, Role: consensus.Voter},
		{ID: 2, Raft: 20, Role: consensus.Voter},
		{ID: 3, Raft: 30, Role: consensus.Witness},
	}
	oneVoter := []consensus.Member{
		{ID: 1, Raft: 10, Role: consensus.Voter},
		{ID: 2, Raft: 20, Role: consensus.Learner},
	}
	enterJointCC := &pb.ConfChangeV2{
		Transition: pb.ConfChangeTransitionJointExplicit.Enum(),
		Changes: []*pb.ConfChangeSingle{
			{Type: pb.ConfChangeAddLearnerNode.Enum(), NodeId: new(uint64(20))},
			{Type: pb.ConfChangeRemoveNode.Enum(), NodeId: new(uint64(30))},
		},
		Context: confChangeCtx(
			struct {
				role consensus.Role
				node uint64
			}{consensus.Learner, 2},
			struct {
				role consensus.Role
				node uint64
			}{0, 3},
		),
	}

	duplicate := &pb.ConfChangeV2{}
	for _, m := range []consensus.Member{threeVoters[0], threeVoters[2]} {
		duplicate.Changes = append(duplicate.Changes,
			&pb.ConfChangeSingle{Type: pb.ConfChangeAddLearnerNode.Enum(), NodeId: new(m.Raft)},
			&pb.ConfChangeSingle{Type: pb.ConfChangeRemoveNode.Enum(), NodeId: new(m.Raft)})
		duplicate.Context = binary.BigEndian.AppendUint64(append(duplicate.Context, byte(consensus.Learner)), m.ID)
		duplicate.Context = binary.BigEndian.AppendUint64(append(duplicate.Context, 0), m.ID)
	}

	for _, tc := range []struct {
		name      string
		members   []consensus.Member
		self      uint64
		setupCC   *pb.ConfChangeV2
		forgedCC  *pb.ConfChangeV2
		wantJoint bool
	}{
		{
			name:     "demote and remove the same outgoing voters",
			members:  threeVoters,
			self:     2,
			forgedCC: duplicate,
		},
		{
			name:     "empty LeaveJoint outside joint",
			members:  threeVoters,
			self:     2,
			forgedCC: &pb.ConfChangeV2{},
		},
		{
			name:      "enter joint while already joint",
			members:   threeVoters,
			self:      2,
			setupCC:   enterJointCC,
			wantJoint: true,
			forgedCC: &pb.ConfChangeV2{
				Changes: []*pb.ConfChangeSingle{
					{Type: pb.ConfChangeAddLearnerNode.Enum(), NodeId: new(uint64(40))},
					{Type: pb.ConfChangeAddLearnerNode.Enum(), NodeId: new(uint64(50))},
				},
				Context: confChangeCtx(
					struct {
						role consensus.Role
						node uint64
					}{consensus.Learner, 4},
					struct {
						role consensus.Role
						node uint64
					}{consensus.Learner, 5},
				),
			},
		},
		{
			name:      "simple change while already joint",
			members:   threeVoters,
			self:      2,
			setupCC:   enterJointCC,
			wantJoint: true,
			forgedCC: &pb.ConfChangeV2{
				Changes: []*pb.ConfChangeSingle{{Type: pb.ConfChangeAddLearnerNode.Enum(), NodeId: new(uint64(40))}},
				Context: confChangeCtx(struct {
					role consensus.Role
					node uint64
				}{consensus.Learner, 4}),
			},
		},
		{
			name:    "remove last voter",
			members: oneVoter,
			self:    2,
			forgedCC: &pb.ConfChangeV2{
				Changes: []*pb.ConfChangeSingle{{Type: pb.ConfChangeRemoveNode.Enum(), NodeId: new(uint64(10))}},
				Context: confChangeCtx(struct {
					role consensus.Role
					node uint64
				}{0, 1}),
			},
		},
		{
			name:    "demote last voter",
			members: oneVoter,
			self:    2,
			forgedCC: &pb.ConfChangeV2{
				Changes: []*pb.ConfChangeSingle{{Type: pb.ConfChangeAddLearnerNode.Enum(), NodeId: new(uint64(10))}},
				Context: confChangeCtx(struct {
					role consensus.Role
					node uint64
				}{consensus.Learner, 1}),
			},
		},
		{
			name:    "remove all voters in joint change",
			members: threeVoters,
			self:    2,
			forgedCC: &pb.ConfChangeV2{
				Changes: []*pb.ConfChangeSingle{
					{Type: pb.ConfChangeRemoveNode.Enum(), NodeId: new(uint64(10))},
					{Type: pb.ConfChangeRemoveNode.Enum(), NodeId: new(uint64(20))},
					{Type: pb.ConfChangeRemoveNode.Enum(), NodeId: new(uint64(30))},
				},
				Context: confChangeCtx(
					struct {
						role consensus.Role
						node uint64
					}{0, 1},
					struct {
						role consensus.Role
						node uint64
					}{0, 2},
					struct {
						role consensus.Role
						node uint64
					}{0, 3},
				),
			},
		},
		{
			name:    "unknown transition enum",
			members: threeVoters,
			self:    2,
			forgedCC: &pb.ConfChangeV2{
				Transition: pb.ConfChangeTransition(99).Enum(),
				Changes:    []*pb.ConfChangeSingle{{Type: pb.ConfChangeAddLearnerNode.Enum(), NodeId: new(uint64(40))}},
				Context: confChangeCtx(struct {
					role consensus.Role
					node uint64
				}{consensus.Learner, 4}),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := &kernel{t: t, fs: newMemFS()}
			k.p = New(k, LAN)
			t.Cleanup(k.p.Stop)
			k.p.openFS = func(string) fsys { return k.fs }
			if err := k.p.Start(consensus.Start{Self: tc.self, Epoch: ep, Members: tc.members, Force: true}); err != nil {
				t.Fatal(err)
			}
			selfRaft := k.p.self
			var prevIdx, prevTerm uint64
			if tc.setupCC != nil {
				deliverConfChange(t, k.p, ep, 1, 10, selfRaft, 1, 0, 0, tc.setupCC)
				if k.failed || !k.p.running() {
					t.Fatalf("setup conf change failed: failed=%v running=%v", k.failed, k.p.running())
				}
				if k.p.joint() != tc.wantJoint {
					t.Fatalf("setup joint=%v; want %v", k.p.joint(), tc.wantJoint)
				}
				prevIdx, prevTerm = 1, 1
			}
			wantConf, wantNodes, wantRoles, wantConfIndex := cloneMeta(k.p.st.meta)

			// First receive must fail cleanly via p.fail without panicking.
			deliverConfChange(t, k.p, ep, 1, 10, selfRaft, 1, prevIdx, prevTerm, tc.forgedCC)
			if !k.failed || k.p.running() || k.applied != prevIdx {
				t.Fatalf("first receive did not fail cleanly: failed=%v running=%v", k.failed, k.p.running())
			}
			assertMetaEqual(t, "after first receive", k.p.st.meta, wantConf, wantNodes, wantRoles, wantConfIndex)

			if _, commit := k.fs.durableLast(); commit != prevIdx+1 {
				t.Fatalf("invalid entry was not committed: %d", commit)
			}
			// Persisted WAL metadata and ConfState must stay unchanged.
			st, ok, err := openStore(k.fs)
			if err != nil || !ok {
				t.Fatalf("openStore after first receive: ok=%v err=%v", ok, err)
			}
			st.wal.close()
			assertMetaEqual(t, "WAL after first receive", st.meta, wantConf, wantNodes, wantRoles, wantConfIndex)

			// Restart and replay on next Tick must also fail safely without
			// panicking, keeping full config, bindings, and confIndex intact.
			k2 := &kernel{t: t, fs: k.fs, applied: k.applied}
			k2.p = New(k2, LAN)
			t.Cleanup(k2.p.Stop)
			k2.p.openFS = func(string) fsys { return k2.fs }
			if err := k2.p.Start(consensus.Start{Self: tc.self, Epoch: ep, Applied: k2.applied}); err != nil {
				t.Fatalf("restart Start: %v", err)
			}
			assertMetaEqual(t, "after restart Start", k2.p.st.meta, wantConf, wantNodes, wantRoles, wantConfIndex)

			k2.p.Tick()
			if !k2.failed || k2.p.running() || k2.applied != prevIdx {
				t.Fatalf("restart replay did not fail cleanly: failed=%v running=%v", k2.failed, k2.p.running())
			}
			assertMetaEqual(t, "after restart replay", k2.p.st.meta, wantConf, wantNodes, wantRoles, wantConfIndex)

			st2, ok, err := openStore(k2.fs)
			if err != nil || !ok {
				t.Fatalf("openStore after restart replay: ok=%v err=%v", ok, err)
			}
			st2.wal.close()
			assertMetaEqual(t, "WAL after restart replay", st2.meta, wantConf, wantNodes, wantRoles, wantConfIndex)
		})
	}
}

// Valid auto-leave (&pb.ConfChangeV2{} after entering a joint config
// with AutoLeave) must keep working on both leader proposal and follower
// MsgApp commit paths.
func TestCommittedConfChangeKeepsValidAutoLeaveWorking(t *testing.T) {
	ep := consensus.Epoch{N: 1, Node: 1}
	threeVoters := []consensus.Member{
		{ID: 1, Raft: 10, Role: consensus.Voter},
		{ID: 2, Raft: 20, Role: consensus.Voter},
		{ID: 3, Raft: 30, Role: consensus.Witness},
	}

	// Follower path: enter joint (Auto -> AutoLeave=true) then empty LeaveJoint.
	k := &kernel{t: t, fs: newMemFS()}
	k.p = New(k, LAN)
	t.Cleanup(k.p.Stop)
	k.p.openFS = func(string) fsys { return k.fs }
	if err := k.p.Start(consensus.Start{Self: 2, Epoch: ep, Members: threeVoters, Force: true}); err != nil {
		t.Fatal(err)
	}
	jointAuto := &pb.ConfChangeV2{
		Changes: []*pb.ConfChangeSingle{
			{Type: pb.ConfChangeAddLearnerNode.Enum(), NodeId: new(uint64(20))},
			{Type: pb.ConfChangeRemoveNode.Enum(), NodeId: new(uint64(30))},
		},
		Context: confChangeCtx(
			struct {
				role consensus.Role
				node uint64
			}{consensus.Learner, 2},
			struct {
				role consensus.Role
				node uint64
			}{0, 3},
		),
	}
	deliverConfChange(t, k.p, ep, 1, 10, 20, 1, 0, 0, jointAuto)
	if k.failed || !k.p.running() || !k.p.joint() || !k.p.st.conf.GetAutoLeave() || k.p.st.confIndex != 1 {
		t.Fatalf("enter auto-leave joint failed: failed=%v joint=%v autoLeave=%v confIndex=%d",
			k.failed, k.p.joint(), k.p.st.conf.GetAutoLeave(), k.p.st.confIndex)
	}
	deliverConfChange(t, k.p, ep, 1, 10, 20, 1, 1, 1, &pb.ConfChangeV2{})
	if k.failed || !k.p.running() || k.p.joint() || k.p.st.confIndex != 2 {
		t.Fatalf("valid auto-leave failed: failed=%v running=%v joint=%v confIndex=%d",
			k.failed, k.p.running(), k.p.joint(), k.p.st.confIndex)
	}
	want := []consensus.Member{{ID: 1, Raft: 10, Role: consensus.Voter}, {ID: 2, Raft: 20, Role: consensus.Learner}}
	if got := k.p.Members(); len(got) != len(want) || !slices.Contains(got, want[0]) || !slices.Contains(got, want[1]) {
		t.Fatalf("members after auto-leave = %v; want %v", got, want)
	}

	// Sole-voter leader path: Change triggers joint entry + automatic LeaveJoint.
	lk := &kernel{t: t, fs: newMemFS()}
	lk.p = New(lk, LAN)
	t.Cleanup(lk.p.Stop)
	lk.p.openFS = func(string) fsys { return lk.fs }
	if err := lk.p.Start(consensus.Start{Self: 1, Epoch: ep, Members: []consensus.Member{{ID: 1, Raft: 10, Role: consensus.Voter}}, Force: true}); err != nil {
		t.Fatal(err)
	}
	if !lk.lead() {
		t.Fatal("sole voter did not lead")
	}
	if err := lk.p.Change([]consensus.Change{
		{Node: 2, Raft: 20, Role: consensus.Learner},
		{Node: 3, Raft: 30, Role: consensus.Learner},
	}); err != nil {
		t.Fatalf("leader joint Change failed: %v", err)
	}
	if lk.failed || !lk.p.running() || lk.p.joint() {
		t.Fatalf("leader did not auto-leave joint: failed=%v running=%v joint=%v", lk.failed, lk.p.running(), lk.p.joint())
	}
	if len(lk.p.Members()) != 3 {
		t.Fatalf("leader members after auto-leave = %v", lk.p.Members())
	}
}
