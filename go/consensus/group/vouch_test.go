package group

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/consensus"
)

// A voter's word that a Node leads lapses once the configuration
// changes: while that voter sleeps, a leader it named and that was since
// removed is not heard on it. A learner's word counts for nothing.
func TestAWordForALeaderLapsesWithTheConfiguration(t *testing.T) {
	n := threeMembers(t, true)
	n.sleep(nodeA)
	n.until(time.Minute, "B leads", func() bool { l := n.ready(); return l != nil && l.cfg.Self == nodeB })
	b := n.nodes[nodeB]
	term := b.Status().Term + 100
	body, err := json.Marshal(status{Epoch: b.Status().Epoch, Applied: 1, Leader: stranger, Term: term, Conf: b.Status().Conf})
	if err != nil {
		t.Fatal(err)
	}
	b.Recv(laptop, envelope(kindStatus, body))
	if b.vouched(stranger, 0, term) {
		t.Fatal("a learner's word was taken")
	}
	b.Recv(nodeA, envelope(kindStatus, body))
	if !b.vouched(stranger, 0, term) {
		t.Fatal("a member's word was not taken")
	}
	n.changed(consensus.Change{Node: laptop, Remove: true})
	if b.vouched(stranger, 0, term) {
		t.Fatal("a word said in another configuration still admits the Node it named")
	}
}

// A voter's word said before a Node was removed, arriving after the
// removal with no term passed, does not admit the removed Node: the word
// counts under the configuration its sayer had, not the receiver's.
func TestAWordSaidBeforeARemovalArrivingAfterItIsNotTaken(t *testing.T) {
	n := threeMembers(t, true)
	n.sleep(nodeA)
	n.until(time.Minute, "B leads", func() bool { l := n.ready(); return l != nil && l.cfg.Self == nodeB })
	b := n.nodes[nodeB]
	before := b.Status()
	n.changed(consensus.Change{Node: laptop, Remove: true})
	if b.Status().Term != before.Term {
		t.Fatalf("the term passed during the removal: %d to %d", before.Term, b.Status().Term)
	}
	say := func(conf uint64) []byte {
		body, err := json.Marshal(map[string]any{"epoch": before.Epoch, "applied": 1, "leader": laptop, "term": before.Term, "conf": conf})
		if err != nil {
			t.Fatal(err)
		}
		return envelope(kindStatus, body)
	}
	b.Recv(nodeA, say(before.Conf))
	if b.vouched(laptop, 0, before.Term) {
		t.Fatal("a word said before the removal admits the removed Node")
	}
	b.Recv(nodeA, say(b.Status().Conf))
	if !b.vouched(laptop, 0, before.Term) {
		t.Fatal("a word said under the current configuration was not taken")
	}
}

// A voter asleep through a learner's promotion follows it once awake,
// when it leads: the voters it knows say so, under a configuration
// later than its own, and it catches up from the new leader.
func TestASleeperFollowsALearnerPromotedWhileItSlept(t *testing.T) {
	n := threeMembers(t, true)
	n.lead(nodeA)
	n.sleep(nodeB)
	n.changed(consensus.Change{Node: laptop, Role: consensus.Voter})
	n.lead(laptop)
	n.mustPut(laptop, "k", "v")
	l, b := n.nodes[laptop], n.nodes[nodeB]
	n.wake(nodeB)
	n.until(time.Minute, "the sleeper follows the promoted leader", func() bool {
		return b.Status().Leader == laptop && b.Status().Conf == l.Status().Conf && n.value(nodeB, "k") == "v"
	})
}

// A learner's word that a Node leads, said before its promotion, is not
// kept for after it, whatever configuration it names: a learner's word
// counts for nothing when it is said.
func TestALearnersWordIsNotKeptForItsPromotion(t *testing.T) {
	n := threeMembers(t, true)
	n.lead(nodeA)
	n.sleep(nodeB)
	n.changed(consensus.Change{Node: laptop, Role: consensus.Voter})
	a, b := n.nodes[nodeA], n.nodes[nodeB]
	term := n.term() + 100
	body, err := json.Marshal(status{Epoch: b.Status().Epoch, Applied: 1, Leader: stranger, Term: term, Conf: a.Status().Conf})
	if err != nil {
		t.Fatal(err)
	}
	// B, asleep, still has the laptop as a learner.
	b.Recv(laptop, envelope(kindStatus, body))
	n.drop = func(from, to uint64, msg []byte) bool { return from == laptop && to == nodeB && msg[0] == kindStatus }
	n.wake(nodeB)
	n.until(time.Minute, "the sleeper applies the promotion", func() bool { return b.Status().Conf == a.Status().Conf })
	if b.vouched(stranger, 0, term) {
		t.Fatal("a learner's word said before its promotion was taken after it")
	}
}

// A follower that applied its leader's demotion, before any election,
// does not say the former leader leads: another member that applied it
// is then not made to take the former leader's messages at that term.
func TestADemotedLeaderIsNotVouchedFor(t *testing.T) {
	n := threeMembers(t, true)
	n.changed(consensus.Change{Node: laptop, Role: consensus.Voter})
	n.lead(nodeA)
	a, b, l := n.nodes[nodeA], n.nodes[nodeB], n.nodes[laptop]
	term := a.Status().Term
	if _, err := a.ChangeMembers(n.joining(consensus.Change{Node: nodeA, Role: consensus.Learner})...); err != nil {
		t.Fatal(err)
	}
	demoted := func(x *Node) bool {
		return !x.Status().Joint && slices.ContainsFunc(x.Members(), func(m consensus.Member) bool { return m.ID == nodeA && !m.Role.Votes() })
	}
	n.until(time.Minute, "B and the laptop apply the demotion", func() bool { return demoted(b) && demoted(l) })
	if got := b.Status(); got.Leader != nodeA || got.Term != term {
		t.Fatalf("an election came first: %+v", got)
	}
	clear(n.queues)
	b.gossip()
	for _, msg := range n.queues[[2]uint64{nodeB, laptop}] {
		var s status
		if msg[0] == kindStatus && json.Unmarshal(msg[1:], &s) == nil && s.Leader == nodeA {
			t.Fatalf("B says the demoted leader leads: %+v", s)
		}
		l.Recv(nodeB, msg)
	}
	if l.vouched(nodeA, nodeA, term) {
		t.Fatal("the laptop takes the demoted leader's messages at its term")
	}
}
