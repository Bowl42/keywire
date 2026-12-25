package group

import (
	"errors"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/consensus"
)

// twoVotersAlone reports a configuration of two voters and no witness on
// any Node, which a group must never use.
func (n *net) twoVotersAlone() bool {
	for _, id := range n.ids {
		votes, witnesses := 0, 0
		for _, m := range n.nodes[id].Members() {
			switch m.Role {
			case consensus.Voter:
				votes++
			case consensus.Witness:
				witnesses++
			}
		}
		if votes == 2 && witnesses == 0 {
			return true
		}
	}
	return false
}

// A sole voter becomes three in one joint step: no Node ever uses two
// voters without a witness. A second change while it is under way is
// refused, not reported done.
func TestOneVoterBecomesThreeWithoutPassingTwo(t *testing.T) {
	n := newNet(t, nodeA, nodeB, laptop)
	n.form(voter(nodeA))
	n.until(time.Minute, "it leads", func() bool { return n.ready() != nil })
	all := []consensus.Member{voter(nodeA), member(nodeB, consensus.Learner), member(laptop, consensus.Learner)}
	for _, id := range []uint64{nodeB, laptop} {
		if err := n.nodes[id].Join(n.nodes[nodeA].Status().Epoch, all); err != nil {
			t.Fatal(err)
		}
	}
	n.run(2 * time.Second)
	c, err := n.nodes[nodeA].ChangeMembers(n.joining(consensus.Change{Node: nodeB, Role: consensus.Voter}, consensus.Change{Node: laptop, Role: consensus.Voter})...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.nodes[nodeA].ChangeMembers(n.joining(consensus.Change{Node: nodeB, Remove: true})...); !errors.Is(err, consensus.ErrBusy) {
		t.Fatalf("a second change while one is under way: %v", err)
	}
	for end := n.now + time.Minute; !isDone(c.Done()); n.step() {
		if n.now > end {
			t.Fatal("the change never applied")
		}
		if n.twoVotersAlone() {
			t.Fatalf("two voters without a witness: %v", n.nodes[nodeA].Members())
		}
	}
	if c.Err() != nil {
		t.Fatal(c.Err())
	}
	n.mustPut(n.ready().cfg.Self, "k", "v")
}

// A learner far behind is given a vote only once it has caught up.
func TestALearnerBehindVotesOnlyOnceCaughtUp(t *testing.T) {
	n := threeMembers(t, true)
	n.crash(laptop)
	n.mustPut(n.ready().cfg.Self, "k", "v")
	c, err := n.ready().ChangeMembers(n.joining(consensus.Change{Node: laptop, Role: consensus.Voter})...)
	if err != nil {
		t.Fatal(err)
	}
	n.run(5 * time.Second)
	for _, m := range n.ready().Members() {
		if m.ID == laptop && m.Role != consensus.Learner {
			t.Fatalf("a learner that is down was given role %v", m.Role)
		}
	}
	if isDone(c.Done()) {
		t.Fatalf("the change was answered before it applied: %v", c.Err())
	}
	n.restart(laptop)
	n.until(time.Minute, "it is promoted once caught up", func() bool { return isDone(c.Done()) })
	if c.Err() != nil {
		t.Fatal(c.Err())
	}
}

// Adding voters only, the joint configuration already holds the members
// asked for: the change is answered only once raft has left it.
func TestAnExpansionIsAnsweredOnceTheJointConfigurationIsLeft(t *testing.T) {
	n := newNet(t, nodeA, nodeB, laptop)
	n.form(voter(nodeA))
	n.until(time.Minute, "it leads", func() bool { return n.ready() != nil })
	all := []consensus.Member{voter(nodeA), member(nodeB, consensus.Learner), member(laptop, consensus.Learner)}
	for _, id := range []uint64{nodeB, laptop} {
		if err := n.nodes[id].Join(n.nodes[nodeA].Status().Epoch, all); err != nil {
			t.Fatal(err)
		}
	}
	n.run(2 * time.Second)
	// The entry leaving the joint configuration never reaches the new
	// voters, so raft stays in it.
	n.drop = func(_, _ uint64, raw []byte) bool { return leavesJoint(raw) }
	a := n.nodes[nodeA]
	c, err := a.ChangeMembers(n.joining(consensus.Change{Node: nodeB, Role: consensus.Voter}, consensus.Change{Node: laptop, Role: consensus.Voter})...)
	if err != nil {
		t.Fatal(err)
	}
	target := []consensus.Member{voter(nodeA), voter(nodeB), voter(laptop)}
	n.until(time.Minute, "the joint configuration applies", func() bool { return sameMembers(roles(a.Members()), target) })
	n.run(5 * time.Second)
	if isDone(c.Done()) {
		t.Fatalf("the change was answered (%v) while raft still uses the joint configuration", c.Err())
	}
	n.drop = nil
	n.until(time.Minute, "the change is answered", func() bool { return isDone(c.Done()) })
	if c.Err() != nil {
		t.Fatal(c.Err())
	}
}
