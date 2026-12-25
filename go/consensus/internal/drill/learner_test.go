package drill

import (
	"strings"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/consensus"
)

func TestSleepingLearnerCatchesUpFromSnapshotLargerThanAMessage(t *testing.T) {
	c := threeMembers(t, true)
	for _, n := range c.nodes {
		n.SnapEvery = 50
	}
	c.mustPut(c.leader().ID, "k", "before")
	c.until(time.Minute, "laptop fresh", func() bool { return c.nodes[laptop].Fresh() })

	c.sleep(laptop)
	big := strings.Repeat("x", 8<<10)
	for i := range 200 {
		c.putRetry(c.leader().ID, "big/"+string(rune('a'+i%26))+string(rune('a'+i/26)), big)
	}
	c.mustPut(c.leader().ID, "k", "after")
	c.skip(24 * time.Hour)

	l := c.nodes[laptop]
	c.wake(laptop)
	if l.Fresh() {
		t.Fatal("a learner that slept a day is fresh on waking")
	}
	c.until(time.Minute, "laptop caught up", func() bool { return c.value(laptop, "k") == "after" })
	c.until(time.Minute, "laptop fresh again", l.Fresh)
	if len(l.doc.encode()) <= 1<<20 {
		t.Fatalf("snapshot of %d bytes is not larger than a message", len(l.doc.encode()))
	}
	if l.installs == 0 {
		t.Fatal("laptop caught up from the log, not a snapshot")
	}
	if c.oversized != 0 || c.maxMessage > 1<<20 {
		t.Fatalf("oversized messages: %d, largest %d", c.oversized, c.maxMessage)
	}
}

func TestStampsAgeAcrossSleepAndPartition(t *testing.T) {
	c := threeMembers(t, true)
	c.grant(c.leader().ID, "route", "low", nil)
	c.until(time.Minute, "all allowed", func() bool {
		for _, n := range c.nodes {
			if !n.Allowed("sticky", 1, "route") {
				return false
			}
		}
		return true
	})

	// A laptop holding a ten-minute stamp sleeps a day and wakes cut off.
	c.sleep(laptop)
	c.skip(10 * time.Minute)
	c.partition(laptop)
	c.skip(24 * time.Hour)
	c.wake(laptop)
	c.run(30 * time.Second)
	if c.nodes[laptop].Allowed("sticky", 1, "route") {
		t.Fatal("laptop widened on a stamp a day old")
	}
	c.heal()
	c.until(time.Minute, "laptop fresh after contact", c.nodes[laptop].Fresh)

	// Two Nodes cut off from the majority hear each other: they keep
	// each other company but not fresh.
	c.lead(nodeB)
	c.partition(nodeA, laptop)
	c.run(50 * time.Minute)
	if !c.nodes[nodeA].Allowed("sticky", 1, "route") {
		t.Fatal("A stopped widening before the hour")
	}
	c.run(11 * time.Minute)
	for _, id := range []uint64{nodeA, laptop} {
		if c.nodes[id].Allowed("sticky", 1, "route") {
			t.Fatalf("%d still widens an hour after the last stamp", id)
		}
	}
	if !c.nodes[nodeB].Allowed("sticky", 1, "route") {
		t.Fatal("the majority side stopped widening")
	}
}

func TestTwoNodesWithoutWitnessBehaveAsOneWriter(t *testing.T) {
	c := newCluster(t, member(nodeA, consensus.Voter), member(laptop, consensus.Learner))
	c.electAny()
	a, l := c.nodes[nodeA], c.nodes[laptop]
	c.mustPut(nodeA, "k", "v")
	r, err := a.ReadLinear("k")
	if err != nil || !r.Done || r.Value != "v" {
		t.Fatalf("linear read on the single voter: %+v %v", r, err)
	}
	c.grant(nodeA, "route", "low", nil)
	allowed := func(n *Node) bool { return n.Allowed("sticky", 1, "route") }
	c.until(time.Minute, "voter and learner fresh", func() bool { return allowed(a) && allowed(l) })

	c.sleep(nodeA)
	if _, err := c.put(laptop, "k", "w"); err == nil {
		t.Fatal("learner wrote with the voter asleep")
	}
	rs := l.Restrict("sticky", 1, "revoke:route", "person")
	if allowed(l) {
		t.Fatal("restriction waited for the voter")
	}
	c.wake(nodeA)
	c.until(time.Minute, "restriction committed", func() bool { return a.IsCommitted(rs) })
	if allowed(a) {
		t.Fatal("voter widens past a committed revoke")
	}

	// The voter is lost: the learner recovers and becomes the voter.
	c.crash(nodeA)
	if _, err := l.Recover("voter-lost", false); err != nil {
		t.Fatal(err)
	}
	if err := Validate(l.cons.Members()); err != nil || l.Role() != consensus.Voter {
		t.Fatalf("after recovery %v: %v", l.cons.Members(), err)
	}
	c.electAny()
	c.mustPut(laptop, "k", "after")
	if !l.Restricted("sticky", 1, "route", nil) {
		t.Fatal("recovery lost the revoke")
	}
	c.restart(nodeA)
	c.until(time.Minute, "the old voter rejoins", func() bool { return c.value(nodeA, "k") == "after" })
	if a.Role() != consensus.Learner {
		t.Fatalf("old voter rejoined as %v", a.Role())
	}
}
