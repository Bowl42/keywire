package group

import (
	"slices"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/consensus"
)

// A learner whose Node joins again, under a new raft id, is staged
// again under that id when the leader adds it again: the old one, which
// the Node no longer answers to, leaves in the same change, and the
// Node catches up.
func TestALearnerThatJoinedAgainIsStagedUnderItsNewRaftID(t *testing.T) {
	n := newNet(t, nodeA, nodeB)
	n.form(voter(nodeA))
	n.until(time.Minute, "it leads", func() bool { return n.ready() != nil })
	n.mustPut(nodeA, "k", "v")
	a, b := n.nodes[nodeA], n.nodes[nodeB]
	ep := a.Status().Epoch
	list := []consensus.Member{a.Members()[0], member(nodeB, consensus.Learner)}
	if err := b.Join(ep, list); err != nil {
		t.Fatal(err)
	}
	n.changed(consensus.Change{Node: nodeB, Role: consensus.Learner})
	n.until(time.Minute, "the learner catches up", func() bool { return n.value(nodeB, "k") == "v" })

	if err := b.Join(ep, list); err != nil {
		t.Fatal(err)
	}
	again := b.Status().Raft
	n.changed(consensus.Change{Node: nodeB, Role: consensus.Learner})
	if !slices.Contains(a.Members(), consensus.Member{ID: nodeB, Raft: again, Role: consensus.Learner}) {
		t.Fatalf("staged again as %v, its join drew %d", a.Members(), again)
	}
	n.mustPut(nodeA, "k", "w")
	n.until(time.Minute, "the learner staged again catches up", func() bool { return n.value(nodeB, "k") == "w" })
}
