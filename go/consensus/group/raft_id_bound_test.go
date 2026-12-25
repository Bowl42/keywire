package group

import (
	"errors"
	"slices"
	"testing"

	"github.com/openvandra/keywire/go/consensus"
)

// Replacing a voter, the new Node is never given the raft id of the one
// it replaces: raft would take the change for that member's, and bind
// its id to the new Node.
func TestANewNodeIsNotGivenAMembersRaftID(t *testing.T) {
	n := threeMembers(t, false)
	ms := n.ready().Members()
	b := ms[slices.IndexFunc(ms, func(m consensus.Member) bool { return m.ID == nodeB })]
	_, err := n.ready().ChangeMembers(consensus.Change{Node: nodeB, Remove: true}, consensus.Change{Node: laptop, Raft: b.Raft, Role: consensus.Voter})
	if !errors.Is(err, ErrRaftIDBound) {
		t.Fatalf("a new Node under the raft id of the voter it replaces: %v", err)
	}
}
