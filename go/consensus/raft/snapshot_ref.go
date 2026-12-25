package raft

import (
	"slices"

	pb "go.etcd.io/raft/v3/raftpb"

	"github.com/openvandra/keywire/go/consensus"
)

// keepsSelf reports whether ref binds this member's raft id to this
// Node, and no other raft id to it: matches compares raft ids only, and
// the log keeps the binding ref names. A contained snapshot, which
// installs nothing, is kept in the log all the same.
func (p *Plugin) keepsSelf(ref consensus.SnapshotRef) bool {
	n := 0
	for _, m := range ref.Members {
		if (m.ID == p.selfNode) != (m.Raft == p.self) {
			return false
		}
		if m.ID == p.selfNode {
			n++
		}
	}
	return n == 1
}

// matches reports whether a snapshot's ref names the state raft's own
// metadata says it is: its index, term and configuration. Otherwise raft
// and the kernel would install different states. The configuration is
// compared exactly: raft panics on one that names a member twice, or
// leaves a joint configuration it is not in.
func matches(ref consensus.SnapshotRef, md *pb.SnapshotMetadata) bool {
	if ref.Index != md.GetIndex() || ref.Term != md.GetTerm() {
		return false
	}
	cs := md.GetConfState()
	if len(cs.GetVotersOutgoing()) > 0 || len(cs.GetLearnersNext()) > 0 || cs.GetAutoLeave() {
		return false
	}
	ids := slices.Concat(cs.GetVoters(), cs.GetLearners())
	if len(ids) != len(ref.Members) {
		return false
	}
	seen := map[uint64]bool{}
	for i, id := range ids {
		j := slices.IndexFunc(ref.Members, func(m consensus.Member) bool { return m.Raft == id })
		if seen[id] || j < 0 || ref.Members[j].Role.Votes() != (i < len(cs.GetVoters())) {
			return false
		}
		seen[id] = true
	}
	return true
}
