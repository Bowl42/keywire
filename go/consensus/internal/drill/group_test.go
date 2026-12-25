package drill

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/consensus"
)

func others(c *cluster, id uint64) []uint64 {
	var out []uint64
	for _, o := range c.ids {
		if o != id {
			out = append(out, o)
		}
	}
	return out
}

// putRetry retries a write by the same op, as a client does when the
// leader changed under it; the op makes the retry apply once.
func (c *cluster) putRetry(id uint64, key, value string) Result {
	c.t.Helper()
	cmd := Command{Op: nextOp("put"), Kind: KindPut, Key: key, Value: value}
	for range 5 {
		r, err := c.write(id, cmd)
		if err == nil {
			return r
		}
		c.run(time.Second)
	}
	c.t.Fatalf("put %s through %d never applied", key, id)
	return Result{}
}

func TestPartitionedLeaderStopsAndMajorityElects(t *testing.T) {
	c := threeMembers(t, false)
	old := c.leader()
	c.mustPut(old.ID, "k", "1")

	c.partition(old.ID)
	if _, err := c.put(old.ID, "k", "lost"); err == nil {
		t.Fatal("a leader cut off from the majority committed a write")
	}
	c.until(20*time.Second, "majority side elects", func() bool {
		l := c.leader()
		return l != nil && l.ID != old.ID
	})
	now := c.leader()
	c.mustPut(now.ID, "k", "2")
	term := c.term()

	c.heal()
	c.run(20 * time.Second)
	if c.leader() == nil || c.leader().ID != now.ID || c.term() != term {
		t.Fatalf("returning member disrupted the leader: leader %v term %d → %d", c.leader(), term, c.term())
	}
	if c.value(old.ID, "k") != "2" || old.doc.Items["k"].Value == "lost" {
		t.Fatalf("returning member holds %q", c.value(old.ID, "k"))
	}
}

func TestEachMemberStoppedInTurnWritesContinue(t *testing.T) {
	c := threeMembers(t, false)
	for i, id := range c.ids {
		c.crash(id)
		up := others(c, id)
		c.until(20*time.Second, "leader among the rest", func() bool { return c.leader() != nil })
		v := string(rune('a' + i))
		if r := c.putRetry(up[0], "k", v); r.Code != OK {
			t.Fatalf("write with %d down: %s", id, r.Code)
		}
		c.restart(id)
		c.until(20*time.Second, "restarted member catches up from its log", func() bool { return c.value(id, "k") == v })
	}
}

func TestWitnessLeadsWhenItAloneHoldsTheNewestEntry(t *testing.T) {
	c := threeMembers(t, false)
	c.lead(nodeA)
	c.partition(nodeB)
	c.mustPut(nodeA, "k", "newest")
	c.crash(nodeA)
	c.heal()

	var first *Node
	c.until(30*time.Second, "a leader without A", func() bool { first = c.leader(); return first != nil })
	if first.ID != witness {
		t.Fatalf("Node %d behind the witness was elected", first.ID)
	}
	c.until(30*time.Second, "witness hands over to the caught-up Node", func() bool {
		return c.leader() != nil && c.leader().ID == nodeB
	})
	if c.value(nodeB, "k") != "newest" {
		t.Fatal("B leads without the entry the witness held")
	}
	c.mustPut(nodeB, "k", "after")
}

func TestSleptLeaderAnswersNoReadFromStaleState(t *testing.T) {
	c := threeMembers(t, false)
	old := c.leader()
	c.mustPut(old.ID, "k", "old")
	c.sleep(old.ID)
	c.until(30*time.Second, "others elect", func() bool { return c.leader() != nil })
	c.putRetry(c.leader().ID, "k", "new")

	c.wake(old.ID)
	r, err := old.ReadLinear("k")
	if err != nil {
		return // refused outright: no stale answer
	}
	c.until(time.Minute, "the read is answered", func() bool { return r.Done })
	if r.Err == nil && r.Value != "new" {
		t.Fatalf("woken leader answered %q from stale state", r.Value)
	}
}

func TestWritesInFlightConflictAndExpire(t *testing.T) {
	c := threeMembers(t, false)
	old := c.leader()
	c.partition(old.ID)
	first, err := old.Write(Command{Op: "x", Kind: KindPut, Key: "k", Value: "a"})
	if err != nil {
		t.Fatal(err)
	}
	// Another payload under the same op waits for its own entry: which
	// one commits first decides.
	other, err := old.Write(Command{Op: "x", Kind: KindPut, Key: "k", Value: "b"})
	if err != nil || other == first || other.Done {
		t.Fatalf("same op, other payload: %+v %v", other, err)
	}
	// Proposals lost with a leader cut off fill every slot.
	for i := range maxPending - 2 {
		if _, err := old.Write(Command{Op: fmt.Sprint("lost-", i), Kind: KindPut, Key: "k", Value: "lost"}); err != nil {
			t.Fatal(i, err)
		}
	}
	if _, err := old.Write(Command{Op: "one-more", Kind: KindPut, Key: "k"}); err == nil {
		t.Fatal("writes in flight are not bounded")
	}
	c.until(20*time.Second, "majority side elects", func() bool { l := c.leader(); return l != nil && l.ID != old.ID })
	c.heal()
	c.until(time.Minute, "lost proposals expire", func() bool { return first.Done && other.Done })
	if first.Err == nil || other.Err == nil {
		t.Fatalf("a lost proposal answered %+v %+v", first.Result, other.Result)
	}
	c.mustPut(old.ID, "k", "after")
}

func TestRetriesNeitherDropNorExtendAWrite(t *testing.T) {
	c := threeMembers(t, true)
	old := c.leader()
	x := Command{Op: "x", Kind: KindPut, Key: "k", Value: "a"}
	c.partition(old.ID)
	p, err := old.Write(x)
	if err != nil {
		t.Fatal(err)
	}
	c.until(20*time.Second, "the cut-off leader steps down", func() bool { return !old.Consensus().Leads })
	if _, err := old.Write(x); err == nil {
		t.Fatal("a retry was accepted with no leader")
	}
	c.until(waitFor, "the first waiter is answered after a failed retry", func() bool { return p.Done })
	if p.Err == nil {
		t.Fatalf("a lost proposal answered %+v", p.Result)
	}

	// A learner cut off forwards every retry into the void: each is
	// accepted, and none extends the first deadline.
	c.heal()
	lp := c.nodes[laptop]
	c.until(time.Minute, "the laptop follows a leader", func() bool { return c.leader() != nil && lp.Consensus().Leader != 0 })
	c.partition(laptop)
	y := Command{Op: "y", Kind: KindPut, Key: "k", Value: "b"}
	q, err := lp.Write(y)
	if err != nil {
		t.Fatal(err)
	}
	c.until(waitFor+time.Second, "retries keep the deadline", func() bool {
		if c.now%(2*time.Second) == 0 && !q.Done {
			if again, err := lp.Write(y); err != nil || again != q {
				t.Fatalf("retry: %v", err)
			}
		}
		return q.Done
	})
	if !errors.Is(q.Err, ErrExpired) {
		t.Fatalf("a forwarded write lost in a partition answered %+v %v", q.Result, q.Err)
	}
}

func TestRetryIsAnsweredByTheOpsWinnerNotTheEntry(t *testing.T) {
	c := threeMembers(t, false)
	c.lead(nodeB)
	x := Command{Op: "x", Kind: KindPut, Key: "k", Value: "a"}
	if r, err := c.write(nodeA, x); err != nil || r.Code != OK {
		t.Fatal(r.Code, err)
	}
	// A retries x; B, the leader, takes x with another payload first, so
	// its entry precedes the retry's.
	pa, err := c.nodes[nodeA].Write(x)
	if err != nil {
		t.Fatal(err)
	}
	pb, err := c.nodes[nodeB].Write(Command{Op: "x", Kind: KindPut, Key: "k", Value: "b"})
	if err != nil {
		t.Fatal(err)
	}
	c.until(10*time.Second, "both answered", func() bool { return pa.Done && pb.Done })
	if pa.Result.Code != OK || pb.Result.Code != OpConflict {
		t.Fatalf("retry of the committed payload %s, other payload %s", pa.Result.Code, pb.Result.Code)
	}
	if c.value(nodeA, "k") != "a" {
		t.Fatalf("k = %q", c.value(nodeA, "k"))
	}
}

func TestLocalRetryIsAnsweredByTheOpsWinner(t *testing.T) {
	c := threeMembers(t, true)
	lp := c.nodes[laptop]
	c.until(time.Minute, "the laptop follows", func() bool { return c.leader() != nil && lp.Consensus().Leader != 0 })
	// x commits with payload a while the laptop is cut off; there, b is
	// submitted under x, then a is retried, before x applies.
	c.partition(laptop)
	a := Command{Op: "x", Kind: KindPut, Key: "k", Value: "a"}
	b := Command{Op: "x", Kind: KindPut, Key: "k", Value: "b"}
	if r, err := c.write(c.leader().ID, a); err != nil || r.Code != OK {
		t.Fatal(r.Code, err)
	}
	pb, err := lp.Write(b)
	if err != nil {
		t.Fatal(err)
	}
	pa, err := lp.Write(a)
	if err != nil {
		t.Fatal(err)
	}
	if pa.Done || pb.Done {
		t.Fatalf("answered before x applied here: a %s, b %s", pa.Result.Code, pb.Result.Code)
	}
	// Both forwarded proposals are lost in the partition: x applying
	// still answers both waiters.
	c.deliver()
	c.heal()
	c.until(10*time.Second, "x applies on the laptop", func() bool { return pa.Done && pb.Done })
	if pa.Result.Code != OK || pb.Result.Code != OpConflict || pb.Err != nil {
		t.Fatalf("committed payload %s, other payload %s %v", pa.Result.Code, pb.Result.Code, pb.Err)
	}
}

func TestReadsInFlightExpireOrAreDropped(t *testing.T) {
	c := threeMembers(t, true)
	c.mustPut(c.leader().ID, "k", "v")
	lp := c.nodes[laptop]
	c.until(time.Minute, "the laptop follows", func() bool { return lp.Consensus().Leader != 0 && c.value(laptop, "k") == "v" })
	c.partition(laptop)
	r, err := lp.ReadLinear("k")
	if err != nil {
		t.Fatal(err)
	}
	c.until(waitFor+time.Second, "a read whose index never comes is answered", func() bool { return r.Done })
	if !errors.Is(r.Err, ErrExpired) {
		t.Fatalf("read answered %q %v", r.Value, r.Err)
	}

	l := c.leader()
	c.partition(l.ID)
	r, err = l.ReadLinear("k")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Recover("alone", false); err != nil {
		t.Fatal(err)
	}
	if !r.Done || !errors.Is(r.Err, ErrDropped) {
		t.Fatalf("read across a change of epoch: done %v, %v", r.Done, r.Err)
	}
}

func TestRacingConditionalWritesLoseAtApply(t *testing.T) {
	c := threeMembers(t, false)
	base := c.mustPut(nodeA, "k", "0").Rev
	x1 := Command{Op: "x1", Kind: KindPut, Key: "k", Value: "a", IfRevision: &base}
	x2 := Command{Op: "x2", Kind: KindPut, Key: "k", Value: "b", IfRevision: &base}
	p1, err1 := c.nodes[nodeA].Write(x1)
	p2, err2 := c.nodes[nodeB].Write(x2)
	if err := errors.Join(err1, err2); err != nil {
		t.Fatal(err)
	}
	// Both race in flight; a retry under the same op only re-sends.
	r1, _ := c.write(nodeA, x1)
	r2, _ := c.write(nodeB, x2)
	if !p1.Done || !p2.Done {
		p1.Result, p2.Result = r1, r2
	}
	if (p1.Result.Code == OK) == (p2.Result.Code == OK) {
		t.Fatalf("results %s and %s: exactly one must win", p1.Result.Code, p2.Result.Code)
	}
}

func TestMembershipChangeRefusedWithoutMajority(t *testing.T) {
	c := threeMembers(t, false)
	c.lead(nodeA)
	l := c.leader()
	c.crash(witness)
	other := others(c, l.ID)[0]
	if other == witness {
		other = others(c, l.ID)[1]
	}
	err := l.ChangeMembers(consensus.Change{Node: other, Remove: true})
	if !errors.Is(err, ErrNoMajority) {
		t.Fatalf("removing %d with the witness down: %v", other, err)
	}
	err = l.ChangeMembers(consensus.Change{Node: witness, Remove: true})
	if !errors.Is(err, ErrTwoVoters) {
		t.Fatalf("leaving two voters without a witness: %v", err)
	}
}

func TestDifferentStateHashesStopWidening(t *testing.T) {
	c := threeMembers(t, false)
	l := c.leader()
	c.grant(l.ID, "route", "low", nil)
	c.until(30*time.Second, "B fresh", func() bool { return c.nodes[nodeB].Allowed("sticky", 1, "route") })

	// A fault in a plugin that applied something else on one Node; the
	// next checkpoint tells.
	b := c.nodes[nodeB]
	b.doc.Items["k"] = Item{Value: "forked"}
	for i := range hashEvery {
		c.mustPut(l.ID, fmt.Sprint("n", i), "v")
	}
	c.run(2 * time.Second)
	if b.Allowed("sticky", 1, "route") {
		t.Fatal("a Node whose hash differs at the same index keeps widening")
	}
}
