package group

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/consensus"
)

// A Node that leaves its group to join another answers nothing from its
// old ledger, is not fresh before the new snapshot, and resumes the join
// after a restart until it has caught up.
func TestJoinDropsTheOldMachineAndSurvivesARestart(t *testing.T) {
	n := newNet(t, nodeA, nodeB)
	a := n.nodes[nodeA]
	if err := formAlone(a, consensus.Epoch{N: 1, Node: nodeA}); err != nil {
		t.Fatal(err)
	}
	n.until(time.Minute, "it leads", func() bool { return a.Ready() })
	p := testProposal{Op: "retried", Principal: "person", Command: put("k", "old")}
	w, err := a.Submit(p.Encode())
	if err != nil {
		t.Fatal(err)
	}
	n.until(time.Minute, "the write applies", func() bool { return done(w) })

	a.Stop()
	ep := consensus.Epoch{N: 2, Node: nodeB}
	bRaft, err := n.nodes[nodeB].FormRaftID()
	if err != nil {
		t.Fatal(err)
	}
	members := []consensus.Member{{ID: nodeB, Raft: bRaft, Role: consensus.Voter}, member(nodeA, consensus.Learner)}
	if err := a.Join(ep, members); err != nil {
		t.Fatal(err)
	}
	if a.Fresh() {
		t.Fatal("fresh before the new group's snapshot")
	}
	if _, err := a.Submit(p.Encode()); !errors.Is(err, ErrNotMember) {
		t.Fatalf("a retry after the join: %v", err)
	}

	n.crash(nodeA)
	n.restart(nodeA)
	if got := n.nodes[nodeA].Status().Epoch; got != ep {
		t.Fatalf("restarted in epoch %v, joined %v", got, ep)
	}
	// The group is formed with the joiner under the raft id its join
	// drew.
	members[1].Raft = n.nodes[nodeA].Status().Raft
	if err := n.nodes[nodeB].Form(context.Background(), ep, members); err != nil {
		t.Fatal(err)
	}
	n.mustPut(nodeB, "k", "new")
	n.until(time.Minute, "the joiner catches up", func() bool { return n.value(nodeA, "k") == "new" })
}

// A join whose list names a member without its raft id is refused
// before anything is dropped: no member stands for its Node's own id.
func TestAJoinListWithoutARaftIDIsRefused(t *testing.T) {
	n := newNet(t, nodeA, nodeB)
	a := n.nodes[nodeA]
	if err := formAlone(a, consensus.Epoch{N: 1, Node: nodeA}); err != nil {
		t.Fatal(err)
	}
	n.until(time.Minute, "it leads", func() bool { return a.Ready() })
	n.mustPut(nodeA, "k", "kept")

	unnamed := []consensus.Member{{ID: nodeB, Role: consensus.Voter}, member(nodeA, consensus.Learner)}
	if err := a.Join(consensus.Epoch{N: 2, Node: nodeB}, unnamed); !errors.Is(err, ErrBadMember) {
		t.Fatalf("a join list without a raft id: %v", err)
	}
	if !a.Ready() || n.value(nodeA, "k") != "kept" {
		t.Fatal("a refused join changed the Node")
	}
}
