package group

import (
	"testing"
	"time"
)

// Two Nodes cut off from the majority keep widening on their last stamp
// for an hour, then stop; the majority goes on stamping.
func TestCutOffNodesStopWideningAfterAnHour(t *testing.T) {
	n := threeMembers(t, true)
	n.until(time.Minute, "every member holds a stamp", func() bool {
		for _, id := range n.ids {
			if !n.nodes[id].Fresh() {
				return false
			}
		}
		return true
	})
	n.partition(nodeB, laptop)
	n.run(50 * time.Minute)
	if !n.nodes[laptop].Fresh() {
		t.Fatal("a stamp under an hour old no longer counts")
	}
	n.run(15 * time.Minute)
	for _, id := range []uint64{nodeB, laptop} {
		if n.nodes[id].Fresh() {
			t.Fatalf("Node %d widens an hour after its last stamp", id)
		}
	}
	if !n.nodes[nodeA].Fresh() || !n.nodes[witness].Fresh() {
		t.Fatal("the majority stopped stamping")
	}
}

// A learner asleep a day on a ten-minute-old stamp wakes stale, and is
// fresh again once it hears the leader; a restart forgets its stamp.
func TestSleepingLearnerDoesNotWiden(t *testing.T) {
	n := threeMembers(t, true)
	n.until(time.Minute, "the laptop holds a stamp", n.nodes[laptop].Fresh)
	n.partition(laptop)
	n.run(10 * time.Minute)
	n.sleep(laptop)
	n.heal()
	n.now += 24 * time.Hour
	n.wake(laptop)
	if n.nodes[laptop].Fresh() {
		t.Fatal("a learner woken from a day's sleep widens")
	}
	n.until(time.Minute, "the laptop is stamped again", n.nodes[laptop].Fresh)
	n.crash(laptop)
	n.restart(laptop)
	if n.nodes[laptop].Fresh() {
		t.Fatal("a restarted Node kept its stamp")
	}
}

// A group whose only vote is this Node's is always fresh.
func TestSingleVoterAlwaysFresh(t *testing.T) {
	n := newNet(t, nodeA)
	n.form(voter(nodeA))
	n.leader()
	n.now += 2 * time.Hour
	if !n.nodes[nodeA].Fresh() {
		t.Fatal("a single voter stopped widening")
	}
}
