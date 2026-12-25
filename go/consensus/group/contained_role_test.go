package group

import (
	"errors"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/consensus"
)

// A snapshot the applied state already contains is still checked before
// raft takes its configuration: one that makes a witness a voter is
// refused.
func TestAContainedSnapshotIsStillRoleChecked(t *testing.T) {
	n := newNet(t, nodeA)
	n.form(voter(nodeA))
	n.until(time.Minute, "it leads", func() bool { return n.ready() != nil })
	w := n.addWitness(witness, 0)
	if err := w.Join(n.nodes[nodeA].Status().Epoch, []consensus.Member{voter(nodeA), member(witness, consensus.Witness)}); err != nil {
		t.Fatal(err)
	}
	n.run(2 * time.Second)
	n.changed(consensus.Change{Node: witness, Role: consensus.Witness})
	n.mustPut(nodeA, "k", "v")
	n.until(time.Minute, "the witness applies", func() bool { return w.Applied() == n.nodes[nodeA].Applied() })

	w.mu.Lock()
	defer w.mu.Unlock()
	body := w.m.Encode()
	d, err := w.snaps.put(body)
	if err != nil {
		t.Fatal(err)
	}
	ref := consensus.SnapshotRef{Epoch: w.m.Epoch(), Index: w.m.Applied(), Digest: d,
		Members: []consensus.Member{voter(nodeA), voter(nodeB), voter(witness)}}
	if err := (host{w}).Install(ref); !errors.Is(err, ErrWitnessRole) {
		t.Fatalf("a contained snapshot made the witness a voter: %v", err)
	}
}
