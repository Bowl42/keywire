package raft

import (
	"slices"
	"testing"

	"github.com/openvandra/keywire/go/consensus"
)

// A voter demoted in a joint change still votes until raft leaves the
// joint configuration. Here the incoming voter never answers, so the
// joint configuration is never left.
func TestADemotedVoterVotesUntilTheJointChangeIsLeft(t *testing.T) {
	k := &kernel{t: t, fs: newMemFS()}
	if err := k.start(true); err != nil {
		t.Fatal(err)
	}
	k.lead()
	if err := k.p.Change([]consensus.Change{{Node: 1, Role: consensus.Learner}, {Node: 2, Role: consensus.Voter}}); err != nil {
		t.Fatal(err)
	}
	if !k.p.joint() {
		t.Fatal("the change did not enter a joint configuration")
	}
	if !slices.ContainsFunc(k.p.Members(), func(m consensus.Member) bool { return m.ID == 1 && m.Role.Votes() }) {
		t.Fatalf("the demoted voter no longer votes in the joint configuration: %v", k.p.Members())
	}
}
