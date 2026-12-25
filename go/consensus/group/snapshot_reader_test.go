package group

import (
	"context"
	"fmt"
	"testing"

	"github.com/openvandra/keywire/go/consensus"
)

// A Node removed from the group reads none of its snapshots again,
// though it knows their digests; a member still does.
func TestARemovedNodeReadsNoSnapshot(t *testing.T) {
	n := newNet(t, nodeA, nodeB, witness, laptop)
	for _, id := range n.ids {
		n.cfgs[id] = withSnapEvery(n.cfgs[id], 8)
		n.nodes[id].cfg.SnapEvery = 8
	}
	n.form(voter(nodeA), voter(nodeB), member(witness, consensus.Witness), member(laptop, consensus.Learner))
	ld := n.leader()
	for i := range 12 {
		n.mustPut(ld.cfg.Self, fmt.Sprint("k", i), "v")
	}
	n.changed(consensus.Change{Node: laptop, Remove: true})
	ld = n.leader()
	if len(ld.snaps.own) == 0 {
		t.Fatal("no snapshot was taken")
	}
	d := ld.snaps.own[len(ld.snaps.own)-1]
	if _, err := (endpoint{n, nodeB}).Fetch(context.Background(), ld.cfg.Self, d); err != nil {
		t.Fatalf("a member cannot read a snapshot: %v", err)
	}
	if _, err := (endpoint{n, laptop}).Fetch(context.Background(), ld.cfg.Self, d); err == nil {
		t.Fatal("a removed Node read a snapshot")
	}
}
