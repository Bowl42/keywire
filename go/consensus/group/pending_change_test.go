package group

import (
	"testing"
	"time"

	"github.com/openvandra/keywire/go/consensus"
)

// A leader cut off with a change it appended loses it to the next
// leader; once it leads again, it makes changes again.
func TestALeaderMakesChangesAgainAfterItsChangeWasOverwritten(t *testing.T) {
	n := threeMembers(t, true)
	n.lead(nodeA)
	a := n.nodes[nodeA]
	n.partition(nodeA)
	if _, err := a.ChangeMembers(n.joining(consensus.Change{Node: laptop, Remove: true})...); err != nil {
		t.Fatal(err)
	}
	n.run(10 * time.Second)
	n.mustPut(nodeB, "k", "v")
	n.heal()
	n.until(30*time.Second, "the cut-off leader takes the new leader's log", func() bool { return n.value(nodeA, "k") == "v" })
	n.lead(nodeA)
	n.changed(consensus.Change{Node: laptop, Remove: true})
}
