package drill

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/consensus"
)

// deliverLink hands over only what is queued from one Node to another.
func (c *cluster) deliverLink(from, to uint64) {
	k := [2]uint64{from, to}
	msgs := c.queues[k]
	delete(c.queues, k)
	for _, m := range msgs {
		c.nodes[to].cons.Recv(from, m)
	}
}

func TestForcedRecoveryFromTheOnlySurvivor(t *testing.T) {
	c := threeMembers(t, false)
	c.lead(nodeA)
	c.grant(nodeA, "route", "low", nil)
	c.grant(nodeA, "content.read", "high", nil)
	b := c.nodes[nodeB]
	if _, err := b.Recover("early", false); !errors.Is(err, ErrMajorityReachable) {
		t.Fatalf("recovery with a majority reachable: %v", err)
	}

	// A replicates a grant and a revoke to B only, and is lost before B
	// learns they were committed; the witness is lost too.
	c.partition(witness)
	revoke := Restriction{Target: "sticky", Gen: 1, Effect: "revoke:route", Origin: nodeA, Hi: 1, By: "person"}
	a := c.nodes[nodeA]
	if _, err := a.Write(Command{Op: "late-grant", Kind: KindGrant, Grant: &Grant{Target: "sticky", Gen: 1, Perm: "tools", Risk: "low"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Write(Command{Op: "late-revoke", Kind: KindRestrict, Restriction: &revoke}); err != nil {
		t.Fatal(err)
	}
	c.deliverLink(nodeA, nodeB)
	clear(c.queues)
	c.crash(nodeA)
	c.crash(witness)
	c.heal()

	rec, err := b.Recover("op-1", false)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := b.Recover("op-1", false); again.Epoch != rec.Epoch {
		t.Fatalf("retry raised the epoch: %v then %v", rec.Epoch, again.Epoch)
	}
	if want := (consensus.Epoch{N: 2, Node: nodeB}); rec.Epoch != want {
		t.Fatalf("epoch %v, want %v", rec.Epoch, want)
	}
	if !slices.Contains(rec.Kept, revoke.Key()) {
		t.Fatalf("revoke in the survivor's tail not kept: %v", rec.Kept)
	}
	if !slices.ContainsFunc(rec.Unknown, func(s string) bool { return strings.HasSuffix(s, ":late-grant") }) {
		t.Fatalf("unapplied grant not listed as unknown: %v", rec.Unknown)
	}
	if _, ok := b.doc.Grants[grantKey("sticky", "tools")]; ok {
		t.Fatal("an uncommitted grant was replayed")
	}
	if !b.Restricted("sticky", 1, "route", nil) {
		t.Fatal("recovery lost the revoke")
	}
	c.electAny()

	// recovering: nothing widens until a person confirms, the high-risk
	// grant only grant by grant; a grant given meanwhile is accepted and
	// waits.
	if b.Allowed("sticky", 1, "content.read") {
		t.Fatal("widening while recovering")
	}
	if r, err := c.write(nodeB, Command{Kind: KindGrant, Grant: &Grant{Target: "sticky", Gen: 1, Perm: "search", Risk: "low"}}); err != nil || r.Code != OK {
		t.Fatal("grant while recovering", r.Code, err)
	}
	if b.Allowed("sticky", 1, "search") {
		t.Fatal("a grant applied while recovering")
	}
	if r, err := c.write(nodeB, Command{Op: "confirm", Kind: KindConfirm}); err != nil || r.Code != OK {
		t.Fatal(r.Code, err)
	}
	if b.Allowed("sticky", 1, "content.read") {
		t.Fatal("high-risk grant applied without its own confirmation")
	}
	if !b.Allowed("sticky", 1, "search") {
		t.Fatal("a low-risk grant accepted while recovering did not apply on confirmation")
	}
	if _, err := c.write(nodeB, Command{Op: "allow", Kind: KindAllow, Key: grantKey("sticky", "content.read")}); err != nil {
		t.Fatal(err)
	}
	if !b.Allowed("sticky", 1, "content.read") {
		t.Fatal("confirmed grant does not apply")
	}

	// The lost voters come back alive: they adopt the new epoch and join
	// as learners.
	c.restart(nodeA)
	c.restart(witness)
	c.mustPut(nodeB, "k", "after")
	c.until(time.Minute, "returning Nodes adopt the epoch", func() bool {
		return c.value(nodeA, "k") == "after" && c.value(witness, "k") == "after"
	})
	if r := c.nodes[nodeA].Role(); r != consensus.Learner {
		t.Fatalf("returning voter rejoined as %v", r)
	}
}

func TestRecoveriesOnBothSidesHigherEpochWins(t *testing.T) {
	c := threeMembers(t, false)
	c.lead(nodeB)
	c.grant(nodeB, "route", "low", nil)
	c.partition(nodeA)
	a, b := c.nodes[nodeA], c.nodes[nodeB]

	if _, err := a.Recover("left", false); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Recover("right", false); !errors.Is(err, ErrMajorityReachable) {
		t.Fatalf("right side has a majority: %v", err)
	}
	if _, err := b.Recover("right", true); err != nil {
		t.Fatal(err)
	}
	c.electAny()
	c.until(30*time.Second, "both sides lead", func() bool { return a.Ready() && (b.Ready() || c.nodes[witness].Ready()) })
	if r, err := c.write(nodeA, Command{Op: "left-write", Kind: KindPut, Key: "k", Value: "left"}); err != nil || r.Code != OK {
		t.Fatal("left side", r.Code, err)
	}
	c.putRetry(nodeB, "k", "right")
	// A restriction taken on the losing side is never discarded.
	r := a.Restrict("sticky", 1, "revoke:route", "person")

	c.heal()
	c.until(time.Minute, "A adopts the higher epoch", func() bool {
		return a.doc.Epoch == b.doc.Epoch && c.value(nodeA, "k") == "right"
	})
	if !slices.Contains(a.Discarded, "left-write") {
		t.Fatalf("losing branch not listed: %v", a.Discarded)
	}
	c.until(time.Minute, "losing side's revoke committed", func() bool { return b.IsCommitted(r) })
}

// splitRecovery recovers A alone on one side and B with the witness on
// the other; B's epoch is the higher one.
func splitRecovery(t *testing.T, c *cluster, left func()) {
	t.Helper()
	c.lead(nodeB)
	c.partition(nodeA)
	a, b := c.nodes[nodeA], c.nodes[nodeB]
	if _, err := a.Recover("left", false); err != nil {
		t.Fatal(err)
	}
	c.until(30*time.Second, "A leads alone", a.Ready)
	left()
	if _, err := b.Recover("right", true); err != nil {
		t.Fatal(err)
	}
	c.until(30*time.Second, "the right side leads", func() bool { return b.Ready() || c.nodes[witness].Ready() })
}

func TestAdoptionKeepsItsDocumentUntilTheSnapshotArrives(t *testing.T) {
	c := threeMembers(t, false)
	a, b := c.nodes[nodeA], c.nodes[nodeB]
	splitRecovery(t, c, func() { c.mustPut(nodeA, "k", "left") })

	// A sees the higher epoch and is cut off again before its snapshot
	// arrives.
	c.heal()
	a.gossipStatus()
	c.partition(nodeA)
	clear(c.queues)
	if a.epoch() != b.doc.Epoch {
		t.Fatal("setup: A did not adopt")
	}
	if c.value(nodeA, "k") != "left" || a.doc.Epoch == b.doc.Epoch {
		t.Fatalf("A replaced its document before the snapshot: epoch %v, k %q", a.doc.Epoch, c.value(nodeA, "k"))
	}
	rec, err := a.Recover("again", false)
	if err != nil {
		t.Fatal(err)
	}
	if rec.From != nodeA || !b.doc.Epoch.Less(rec.Epoch) || c.value(nodeA, "k") != "left" {
		t.Fatalf("recovered from %d at %v, k %q", rec.From, rec.Epoch, c.value(nodeA, "k"))
	}
}

func isSnap(msg []byte) bool {
	m := &pb.Message{}
	return len(msg) > 16 && proto.Unmarshal(msg[16:], m) == nil && m.GetType() == pb.MsgSnap
}

func TestJoiningNodeNeitherWidensNorReads(t *testing.T) {
	c := threeMembers(t, false)
	c.lead(nodeA)
	c.grant(nodeA, "route", "low", nil)
	c.grant(nodeA, "content.read", "high", nil)
	a, b := c.nodes[nodeA], c.nodes[nodeB]
	allowedOnA := func() bool { return a.Allowed("sticky", 1, "route") || a.Allowed("sticky", 1, "content.read") }
	c.until(30*time.Second, "A allowed", func() bool { return a.Allowed("sticky", 1, "content.read") })

	// B, cut off, recovers alone, suspending the grants; A adopts its
	// epoch and is cut off before the snapshot arrives. A write A and the
	// witness committed meanwhile is discarded.
	c.partition(nodeB)
	late := Command{Op: "late", Kind: KindPut, Key: "k", Value: "late"}
	if r, err := c.write(nodeA, late); err != nil || r.Code != OK {
		t.Fatal("setup: late write", r.Code, err)
	}
	if _, err := b.Recover("alone", false); err != nil {
		t.Fatal(err)
	}
	c.until(30*time.Second, "B leads alone", b.Ready)
	c.heal()
	a.gossipStatus()
	c.partition(nodeA)
	clear(c.queues)
	if !a.isJoining() {
		t.Fatal("setup: A did not adopt")
	}
	if allowedOnA() {
		t.Fatal("a joining Node widens from the document its epoch replaces")
	}
	c.run(time.Minute)
	if allowedOnA() {
		t.Fatal("a joining Node widens once cut off")
	}

	// Back in reach, A follows B before the snapshot arrives: B's read
	// index says nothing about A's old document.
	c.drop = func(_, to uint64, msg []byte) bool { return to == nodeA && isSnap(msg) }
	c.heal()
	c.until(time.Minute, "A follows B", func() bool { return a.Consensus().Leader == nodeB })
	if !a.isJoining() {
		t.Fatal("setup: A installed")
	}
	if r, err := a.ReadLinear("k"); !errors.Is(err, ErrJoining) {
		t.Fatalf("a joining Node took a linear read: %+v %v", r, err)
	}
	if p, err := a.Write(late); !errors.Is(err, ErrJoining) {
		t.Fatalf("a joining Node answered a retry from the ledger its epoch replaces: %+v %v", p, err)
	}
	c.drop = nil
	c.until(time.Minute, "A installs the epoch", func() bool { return !a.isJoining() })
	if a.Allowed("sticky", 1, "content.read") {
		t.Fatal("a grant suspended by the recovery applies after installing")
	}
}

func TestJoiningNodeAnswersNoWriteFromItsOldLedger(t *testing.T) {
	c := threeMembers(t, false)
	a, b := c.nodes[nodeA], c.nodes[nodeB]
	x := Command{Op: "x", Kind: KindPut, Key: "k", Value: "left"}
	splitRecovery(t, c, func() {
		if p, err := a.Write(x); err != nil || !p.Done || p.Result.Code != OK {
			t.Fatal("setup: x on A alone", err)
		}
	})
	if r, err := c.write(nodeB, Command{Op: "x", Kind: KindPut, Key: "k", Value: "right"}); err != nil || r.Code != OK {
		t.Fatal("setup: x on B", r.Code, err)
	}

	// A adopts B's epoch and is cut off before installing it: x as A
	// committed it is discarded, so its retry is not answered OK.
	c.heal()
	a.gossipStatus()
	c.partition(nodeA)
	clear(c.queues)
	if !a.isJoining() {
		t.Fatal("setup: A did not adopt")
	}
	if p, err := a.Write(x); !errors.Is(err, ErrJoining) {
		t.Fatalf("a joining Node answered a retry: %+v %v", p, err)
	}
	c.heal()
	c.until(time.Minute, "A installs the epoch", func() bool { return !a.isJoining() })
	if p, err := a.Write(x); err != nil || !p.Done || p.Result.Code != OpConflict {
		t.Fatalf("after installing, the retry is not answered by B's ledger: %+v %v", p, err)
	}
	if b.doc.Items["k"].Value != "right" {
		t.Fatalf("k = %q", b.doc.Items["k"].Value)
	}
}

func TestRecoveryFromNothingAppliedReachesAJoiner(t *testing.T) {
	ms := []consensus.Member{member(nodeA, consensus.Voter), member(nodeB, consensus.Voter), member(witness, consensus.Witness)}
	c := newCluster(t, ms...)
	a, b := c.nodes[nodeA], c.nodes[nodeB]
	// B is cut off before it applies anything, and recovers alone.
	c.partition(nodeB)
	if _, err := b.Recover("alone", false); err != nil {
		t.Fatal(err)
	}
	// Before B ticks: a later compaction would hide an epoch started
	// from index 0.
	if b.lastSnap == 0 {
		t.Fatal("the epoch starts from no snapshot")
	}
	r := b.Restrict("sticky", 1, "revoke:route", "person")
	c.until(30*time.Second, "B commits alone", func() bool { return b.IsCommitted(r) })
	c.heal()
	c.until(time.Minute, "A joins B's epoch", func() bool { return a.doc.Epoch == b.doc.Epoch })
	if !a.doc.Recovering || len(a.doc.Lineage) == 0 {
		t.Fatalf("the joiner built the epoch from its entries alone: recovering %v, lineage %v", a.doc.Recovering, a.doc.Lineage)
	}
}

func TestJoiningPeerIsNoAdoptionSource(t *testing.T) {
	c := threeMembers(t, true)
	a, lp := c.nodes[nodeA], c.nodes[laptop]
	// The laptop sleeps through both recoveries, in epoch 1.
	c.sleep(laptop)
	splitRecovery(t, c, func() {})
	c.heal()
	a.gossipStatus()
	if !a.isJoining() {
		t.Fatal("setup: A did not adopt")
	}
	// The laptop wakes next to A alone: A holds epoch 2's document under
	// the membership of the epoch it joins.
	c.partition(nodeA, laptop)
	clear(c.queues)
	c.wake(laptop)
	lp.gossipStatus()
	if lp.isJoining() || lp.doc.Epoch.N != 1 {
		t.Fatalf("the laptop adopted from a joining peer: joining %v", lp.joining)
	}
}

func TestDiscardedBranchPastTheLedgerCap(t *testing.T) {
	c := threeMembers(t, false)
	a, b := c.nodes[nodeA], c.nodes[nodeB]
	const n = maxOps + 76
	splitRecovery(t, c, func() {
		for i := range n {
			p, err := a.Write(Command{Op: fmt.Sprint("left-", i), Kind: KindPut, Key: "k", Value: fmt.Sprint(i)})
			if err != nil || !p.Done {
				t.Fatal(i, err)
			}
		}
	})
	c.heal()
	c.until(time.Minute, "A adopts", func() bool { return a.doc.Epoch == b.doc.Epoch })
	lost := uint64(0)
	for _, s := range a.Lost {
		lost += s.To - s.From
	}
	if lost < n || !slices.Contains(a.Discarded, "left-0") || !slices.Contains(a.Discarded, fmt.Sprint("left-", n-1)) {
		t.Fatalf("lost %d indexes, %d ops listed (first %v)", lost, len(a.Discarded), a.Discarded[:min(3, len(a.Discarded))])
	}
}

func TestAdoptionKeepsATailOnlyRestrictionAndListsTailWrites(t *testing.T) {
	c := threeMembers(t, false)
	c.lead(nodeA)
	a, b, w := c.nodes[nodeA], c.nodes[nodeB], c.nodes[witness]
	// A, cut off, appends a revoke and a write on the witness only;
	// neither commits.
	c.partition(nodeA)
	r := a.Restrict("sticky", 1, "revoke:route", "person")
	if _, err := a.Write(Command{Op: "tail-put", Kind: KindPut, Key: "k", Value: "tail"}); err != nil {
		t.Fatal(err)
	}
	c.deliverLink(nodeA, witness)
	clear(c.queues)
	c.crash(nodeA)
	if len(w.tail()) < 2 || w.store[r.Key()].Hi != 0 || w.IsCommitted(r) {
		t.Fatal("setup: the witness should hold both only in its tail")
	}

	c.partition(witness)
	if _, err := b.Recover("b", false); err != nil {
		t.Fatal(err)
	}
	c.heal()
	c.until(time.Minute, "the witness adopts", func() bool { return w.epoch() == b.doc.Epoch })
	if !w.Restricted("sticky", 1, "route", nil) {
		t.Fatal("adopting dropped a revoke held only in the tail")
	}
	if !slices.Contains(w.Discarded, "tail-put") {
		t.Fatalf("an unapplied write vanished: %v", w.Discarded)
	}
	c.until(time.Minute, "the revoke is committed in the new epoch", func() bool { return b.IsCommitted(r) })
}

func TestAdoptionKeepsRestrictionsKnownOnlyFromTheLog(t *testing.T) {
	c := threeMembers(t, true)
	c.lead(nodeA)
	// The revoke spreads to B only; A and B commit it, and the witness
	// learns it from the log alone.
	c.partition(witness, laptop)
	r := c.nodes[nodeA].Restrict("sticky", 1, "revoke:route", "person")
	c.until(time.Minute, "A and B commit", func() bool { return c.nodes[nodeB].IsCommitted(r) })
	c.partition(laptop)
	w, l := c.nodes[witness], c.nodes[laptop]
	c.until(time.Minute, "the witness applies it", func() bool { return w.IsCommitted(r) })
	if _, ok := w.store[r.Key()]; ok {
		t.Fatal("the witness heard the revoke by gossip")
	}

	// Its origin and B are lost; the laptop, cut off with older state,
	// recovers alone, and the witness adopts its epoch on heal.
	c.crash(nodeA)
	c.crash(nodeB)
	if _, err := l.Recover("alone", false); err != nil {
		t.Fatal(err)
	}
	c.electAny()
	c.heal()
	c.until(time.Minute, "the witness adopts", func() bool { return w.doc.Epoch == l.doc.Epoch })
	if !w.Restricted("sticky", 1, "route", nil) {
		t.Fatal("adopting dropped a revoke known only from the log")
	}
	c.until(time.Minute, "the revoke is committed in the new epoch", func() bool { return l.IsCommitted(r) })
}

func TestRejectedSnapshotIsNeverInstalled(t *testing.T) {
	c := threeMembers(t, true)
	ld, lp := c.leader(), c.nodes[laptop]
	c.mustPut(ld.ID, "k", "v")
	c.until(time.Minute, "the laptop hears the leader", func() bool { return c.value(laptop, "k") == "v" })
	c.sleep(laptop)
	for i := range 20 {
		c.putRetry(ld.ID, fmt.Sprint("k", i), "v")
	}
	c.wake(laptop)
	before, own := lp.doc.Applied, lp.pinned
	// Snapshots whose configuration does not hold the laptop: raft
	// rejects them, so the kernel must not install them, and staging
	// them must not evict the laptop's own stored snapshot.
	for i := range 3 {
		ld.doc.Items["staged"] = Item{Value: fmt.Sprint(i)}
		term := ld.Consensus().Term
		ref := ld.snapshot()
		ref.Term, ref.Members = term, ld.cons.Members()
		cs := &pb.ConfState{Voters: []uint64{nodeA, nodeB, witness}}
		m := &pb.Message{
			Type: pb.MsgSnap.Enum(), From: new(ld.ID), To: new(laptop), Term: new(term),
			Snapshot: &pb.Snapshot{Data: consensus.MarshalRef(ref), Metadata: &pb.SnapshotMetadata{Index: new(ref.Index), Term: new(term), ConfState: cs}},
		}
		b, err := proto.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		env := binary.BigEndian.AppendUint64(nil, lp.doc.Epoch.N)
		env = binary.BigEndian.AppendUint64(env, lp.doc.Epoch.Node)
		lp.cons.Recv(ld.ID, append(env, b...))
	}
	delete(ld.doc.Items, "staged")
	if lp.doc.Applied != before || lp.installs != 0 {
		t.Fatalf("rejected snapshot installed: applied %d → %d", before, lp.doc.Applied)
	}
	if _, err := ld.fetch(laptop, own); err != nil {
		t.Fatalf("the laptop's stored snapshot was evicted: %v", err)
	}
	c.crash(laptop)
	c.restart(laptop)
	c.until(time.Minute, "laptop catches up after restart", func() bool { return c.value(laptop, "k19") == "v" })
}

func TestRestrictionCrossesPartitionWithoutQuorum(t *testing.T) {
	c := threeMembers(t, true)
	c.lead(nodeB)
	c.grant(nodeB, "route", "low", nil)
	allowed := func(id uint64) bool { return c.nodes[id].Allowed("sticky", 1, "route") }
	c.until(time.Minute, "laptop allowed", func() bool { return allowed(laptop) })

	c.partition(nodeA, laptop)
	r := c.nodes[laptop].Restrict("sticky", 1, "revoke:route", "person")
	if allowed(laptop) || allowed(nodeA) {
		t.Fatal("revoke did not take effect at once on the minority side")
	}
	if !allowed(nodeB) {
		t.Fatal("revoke crossed the partition")
	}
	c.run(10 * time.Second)
	if c.nodes[laptop].IsCommitted(r) {
		t.Fatal("committed without a majority")
	}

	c.heal()
	c.until(time.Minute, "committed on heal", func() bool { return c.nodes[nodeB].IsCommitted(r) })
	if allowed(nodeB) {
		t.Fatal("majority side widens past the revoke")
	}
	// Only a grant that names the revoke's hi re-allows.
	c.grant(nodeB, "route", "low", nil)
	if allowed(nodeB) {
		t.Fatal("a grant that did not see the revoke overrode it")
	}
	c.grant(nodeB, "route", "low", map[string]uint64{r.Key(): r.Hi})
	c.until(30*time.Second, "superseding grant applies", func() bool { return allowed(nodeB) && allowed(laptop) })
}

func TestTwoNodeRecommendation(t *testing.T) {
	two := Recommend([]Candidate{{ID: nodeA, Online: 160}, {ID: laptop, Online: 40}})
	if !two.AddWitness || two.Warning == "" {
		t.Fatal("two Nodes without a witness: no recommendation or cost")
	}
	if want := []consensus.Member{member(nodeA, consensus.Voter), member(laptop, consensus.Learner)}; !slices.Equal(two.Members, want) {
		t.Fatalf("two Nodes: %v", two.Members)
	}
	withW := Recommend([]Candidate{{ID: nodeA, Online: 160}, {ID: nodeB, Online: 150}, {ID: witness, Online: 168, Witness: true}})
	if withW.AddWitness || len(withW.Members) != 3 || withW.Members[2].Role != consensus.Witness {
		t.Fatalf("two Nodes and a witness: %+v", withW)
	}
	if err := Validate([]consensus.Member{member(nodeA, consensus.Voter), member(nodeB, consensus.Voter)}); !errors.Is(err, ErrTwoVoters) {
		t.Fatalf("two voters without a witness: %v", err)
	}
	for _, p := range []Plan{two, withW} {
		if err := Validate(p.Members); err != nil {
			t.Fatalf("recommended %v is invalid: %v", p.Members, err)
		}
	}
}

// A snapshot whose body is not the state its ref names is refused at
// fetch, before raft sees it, and nothing of it is kept.
func TestFetchValidatesBeforeStaging(t *testing.T) {
	c := threeMembers(t, true)
	ld, lp := c.leader(), c.nodes[laptop]
	c.mustPut(ld.ID, "k", "v")
	p, err := ld.cons.Propose(Command{Op: nextOp("put"), Kind: KindPut, Key: "j", Value: "w"}.encode())
	if err != nil || p.Index == 0 || p.Term != ld.Consensus().Term {
		t.Fatalf("the leader did not say where it appended: %+v %v", p, err)
	}
	c.run(time.Second)
	good := ld.snapshot()
	good.Members = ld.cons.Members()
	for name, bad := range map[string]func(*consensus.SnapshotRef){
		"two voters without a witness": func(r *consensus.SnapshotRef) {
			r.Members = []consensus.Member{member(nodeA, consensus.Voter), member(nodeB, consensus.Voter)}
		},
		"another index": func(r *consensus.SnapshotRef) { r.Index++ },
		"another epoch": func(r *consensus.SnapshotRef) { r.Epoch.N++ },
	} {
		ref := good
		bad(&ref)
		if err := lp.Fetch(ld.ID, ref); err == nil {
			t.Errorf("%s: fetched", name)
		}
	}
	if len(lp.staged) != 0 {
		t.Fatalf("a refused snapshot was staged")
	}
	if err := lp.Fetch(ld.ID, good); err != nil {
		t.Fatalf("a valid snapshot: %v", err)
	}
}
