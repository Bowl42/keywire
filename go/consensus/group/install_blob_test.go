package group

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/consensus"
)

// A snapshot whose blob cannot be written is not installed: the Node
// stops, as on a failed disk, rather than apply a state its log would
// name with no blob behind it.
func TestASnapshotWhoseBlobCannotBeWrittenStopsTheNode(t *testing.T) {
	n := newNet(t, nodeA, nodeB)
	n.form(voter(nodeA))
	n.until(time.Minute, "it leads", func() bool { return n.ready() != nil })
	n.mustPut(nodeA, "k", "v")
	b := n.nodes[nodeB]
	if err := b.Join(n.nodes[nodeA].Status().Epoch, []consensus.Member{voter(nodeA), member(nodeB, consensus.Learner)}); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(n.cfgs[nodeB].Dir, "snapshots")
	// Remove the empty directory to fail the write on every platform.
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	n.changed(consensus.Change{Node: nodeB, Role: consensus.Learner})
	n.until(time.Minute, "the snapshot reaches the learner", func() bool { return b.Stopped() || b.Applied() > 0 })
	if !b.Stopped() || b.Applied() > 0 {
		t.Fatalf("installed with no blob written: applied %d, stopped %v", b.Applied(), b.Stopped())
	}
}
