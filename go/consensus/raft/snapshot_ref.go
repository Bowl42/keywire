package raft

import (
	"slices"

	pb "go.etcd.io/raft/v3/raftpb"

	"github.com/Bowl42/keywire/go/consensus"
)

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
