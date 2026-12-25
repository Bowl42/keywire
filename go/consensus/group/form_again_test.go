package group

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/openvandra/keywire/go/consensus"
)

func TestFormRaftIDRetriesDirectorySyncAfterRename(t *testing.T) {
	node := newNet(t, nodeA).nodes[nodeA]
	failure := errors.New("directory sync failed")
	node.syncMembershipDir = func(string) error { return failure }
	if id, err := node.FormRaftID(); id != 0 || !errors.Is(err, failure) {
		t.Fatalf("first draw: id=%d err=%v", id, err)
	}
	visible, ok, err := node.formRaftID()
	if err != nil || !ok {
		t.Fatalf("rename not visible: %v", err)
	}
	if id, err := node.FormRaftID(); id != 0 || !errors.Is(err, failure) {
		t.Fatalf("retry before sync: id=%d err=%v", id, err)
	}
	node.syncMembershipDir = syncDir
	if id, err := node.FormRaftID(); err != nil || id != visible {
		t.Fatalf("retry after recovery: id=%d err=%v, want %d", id, err, visible)
	}
}

// A Node that voted in a term of an epoch, moved to another group, and
// is asked to form the first one again from the list it was formed with
// does not vote again in that term: the list names it under a raft id
// it no longer holds to form under.
func TestFormingAgainFromAnOldListDoesNotVoteTwice(t *testing.T) {
	const term = 50
	n := newNet(t, nodeA, nodeB, laptop)
	ep := consensus.Epoch{N: 1, Node: nodeA}
	list := []consensus.Member{voter(nodeA), voter(nodeB), voter(laptop)}
	n.form(list...)
	if !n.askVote(ep, nodeA, nodeA, nodeB, nodeB, term) {
		t.Fatal("no vote for the first candidate")
	}
	other := consensus.Epoch{N: 1, Node: laptop}
	if err := n.nodes[nodeB].Join(other, []consensus.Member{{ID: laptop, Raft: 77, Role: consensus.Voter}, member(nodeB, consensus.Learner)}); err != nil {
		t.Fatal(err)
	}
	err := n.nodes[nodeB].Form(context.Background(), ep, list)
	if err == nil && n.askVote(ep, laptop, laptop, nodeB, nodeB, term) {
		t.Fatalf("formed again from an old list, it voted twice at term %d", term)
	}
	if err == nil {
		t.Fatal("formed again under the raft id it voted with")
	}
}

// The same holds for a Node that lost its whole directory: it drew no
// raft id to form under since.
func TestFormingAgainAfterLosingTheDirectoryDoesNotVoteTwice(t *testing.T) {
	const term = 50
	n := newNet(t, nodeA, nodeB, laptop)
	ep := consensus.Epoch{N: 1, Node: nodeA}
	list := []consensus.Member{voter(nodeA), voter(nodeB), voter(laptop)}
	n.form(list...)
	if !n.askVote(ep, nodeA, nodeA, nodeB, nodeB, term) {
		t.Fatal("no vote for the first candidate")
	}
	n.crash(nodeB)
	if err := os.RemoveAll(n.cfgs[nodeB].Dir); err != nil {
		t.Fatal(err)
	}
	delete(n.down, nodeB)
	node, err := New(context.Background(), n.cfgs[nodeB])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(node.Stop)
	n.nodes[nodeB] = node
	err = node.Form(context.Background(), ep, list)
	if err == nil && n.askVote(ep, laptop, laptop, nodeB, nodeB, term) {
		t.Fatalf("formed again after losing its directory, it voted twice at term %d", term)
	}
	if err == nil {
		t.Fatal("formed again under the raft id it voted with")
	}
}
