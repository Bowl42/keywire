package group

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/consensus"
	"github.com/openvandra/keywire/go/consensus/raft"
)

// A Node run as a witness is a member only as one: it joins as nothing
// else, a leader that has heard it gives it no other role a person asks
// for, and it is never a voter, only a staged witness while it catches
// up.
func TestAWitnessNodeIsOnlyAWitness(t *testing.T) {
	n := newNet(t, nodeA)
	n.form(voter(nodeA))
	n.until(time.Minute, "it leads", func() bool { return n.ready() != nil })
	cfg := Config{Self: witness, Network: testNetwork, Witness: true, Dir: t.TempDir(), Store: &memStore{}, Transport: endpoint{n, witness}, Clock: n,
		Plugin: func(h consensus.Host) consensus.Plugin { return raft.New(h, raft.LAN) },
		Go:     func(f func()) { f() }}
	w, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Stop)
	n.ids, n.nodes[witness], n.cfgs[witness] = append(n.ids, witness), w, cfg
	slices.Sort(n.ids)

	ep := n.nodes[nodeA].Status().Epoch
	if err := w.Join(ep, []consensus.Member{voter(nodeA), member(witness, consensus.Learner)}); !errors.Is(err, ErrWitnessRole) {
		t.Fatalf("a witness joined as a learner: %v", err)
	}
	if err := w.Join(ep, []consensus.Member{voter(nodeA), member(witness, consensus.Witness)}); err != nil {
		t.Fatal(err)
	}
	n.run(2 * time.Second)
	for _, r := range []consensus.Role{consensus.Voter, consensus.Learner} {
		if _, err := n.nodes[nodeA].ChangeMembers(n.joining(consensus.Change{Node: witness, Role: r})...); !errors.Is(err, ErrWitnessRole) {
			t.Fatalf("a witness Node added as a %v: %v", r, err)
		}
	}
	c, err := n.nodes[nodeA].ChangeMembers(n.joining(consensus.Change{Node: witness, Role: consensus.Witness})...)
	if err != nil {
		t.Fatalf("a witness Node added as a witness: %v", err)
	}
	for end := n.now + time.Minute; !isDone(c.Done()); n.step() {
		if n.now > end {
			t.Fatal("the witness was never added")
		}
		for _, id := range n.ids {
			for _, m := range n.nodes[id].Members() {
				if m.ID == witness && m.Role == consensus.Voter {
					t.Fatalf("Node %d applied the witness Node as a %v", id, m.Role)
				}
			}
		}
	}
	if c.Err() != nil || w.Stopped() {
		t.Fatalf("adding the witness: %v, witness stopped %v", c.Err(), w.Stopped())
	}
}

// A Node whose log gives it a vote, restarted as a witness, refuses to
// start: it never resumes a configuration in another role.
func TestAWitnessNeverResumesAnotherRole(t *testing.T) {
	n := newNet(t, nodeA)
	n.form(voter(nodeA))
	n.until(time.Minute, "it leads", func() bool { return n.ready() != nil })
	n.crash(nodeA)
	cfg := n.cfgs[nodeA]
	cfg.Witness = true
	node, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(node.Stop)
	if err := node.Start(); !errors.Is(err, ErrWitnessRole) {
		t.Fatalf("a voter's log resumed under --witness: %v", err)
	}
}

// A witness added past a snapshot, where the joint configuration needs
// its vote, catches up from a snapshot that names it and the group leaves
// the joint configuration: from a sole voter, with a learner in the same
// change, and from three voters to one and the witness.
func TestAWitnessAddedPastASnapshotCatchesUp(t *testing.T) {
	for _, tc := range []struct {
		name   string
		voters []uint64
		change []consensus.Change
		after  []consensus.Member
	}{
		{"sole voter", []uint64{nodeA},
			[]consensus.Change{{Node: witness, Role: consensus.Witness}, {Node: laptop, Role: consensus.Learner}},
			[]consensus.Member{voter(nodeA), member(witness, consensus.Witness), member(laptop, consensus.Learner)}},
		{"three voters", []uint64{nodeA, nodeB, laptop},
			[]consensus.Change{{Node: witness, Role: consensus.Witness}, {Node: nodeB, Remove: true}, {Node: laptop, Remove: true}},
			[]consensus.Member{voter(nodeA), member(witness, consensus.Witness)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newNet(t, nodeA, nodeB, laptop)
			for _, id := range n.ids {
				n.cfgs[id] = withSnapEvery(n.cfgs[id], 4)
				n.nodes[id].cfg.SnapEvery = 4
			}
			var ms []consensus.Member
			for _, id := range tc.voters {
				ms = append(ms, voter(id))
			}
			n.form(ms...)
			n.until(time.Minute, "it leads", func() bool { return n.ready() != nil })
			n.lead(nodeA)
			for i := range 12 {
				n.mustPut(nodeA, fmt.Sprint("k", i), "v")
			}
			cfg := Config{Self: witness, Network: testNetwork, Witness: true, Dir: t.TempDir(), Store: &memStore{}, Transport: endpoint{n, witness}, Clock: n,
				Plugin: func(h consensus.Host) consensus.Plugin { return raft.New(h, raft.LAN) },
				Go:     func(f func()) { f() }, SnapEvery: 4}
			w, err := New(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(w.Stop)
			n.ids, n.nodes[witness], n.cfgs[witness] = append(n.ids, witness), w, cfg
			slices.Sort(n.ids)
			joining := []uint64{witness}
			if len(tc.voters) == 1 {
				joining = append(joining, laptop)
			}
			for _, id := range joining {
				if err := n.nodes[id].Join(n.nodes[nodeA].Status().Epoch, tc.after); err != nil {
					t.Fatal(err)
				}
			}
			n.run(2 * time.Second)
			n.changed(tc.change...)
			n.mustPut(nodeA, "after", "v")
			n.until(time.Minute, "the witness applies the write", func() bool { return n.nodes[witness].Applied() >= n.nodes[nodeA].Applied() })
		})
	}
}

// A witness being staged is one in the configuration, not only in what
// it gossips: a leader restarted after staging it, hearing its appends
// answered and not its status, still gives it no other role and adds no
// second witness, and makes it the witness.
func TestAStagedWitnessIsKnownAfterARestart(t *testing.T) {
	n := newNet(t, nodeA)
	n.form(voter(nodeA))
	n.until(time.Minute, "it leads", func() bool { return n.ready() != nil })
	cfg := Config{Self: witness, Network: testNetwork, Witness: true, Dir: t.TempDir(), Store: &memStore{}, Transport: endpoint{n, witness}, Clock: n,
		Plugin: func(h consensus.Host) consensus.Plugin { return raft.New(h, raft.LAN) },
		Go:     func(f func()) { f() }}
	w, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Stop)
	n.ids, n.nodes[witness], n.cfgs[witness] = append(n.ids, witness), w, cfg
	slices.Sort(n.ids)
	if err := w.Join(n.nodes[nodeA].Status().Epoch, []consensus.Member{voter(nodeA), member(witness, consensus.Witness)}); err != nil {
		t.Fatal(err)
	}
	n.run(2 * time.Second)

	// The witness's answers are lost while it is staged, so it is never
	// caught up enough to vote.
	n.drop = func(from, _ uint64, _ []byte) bool { return from == witness }
	if _, err := n.nodes[nodeA].ChangeMembers(n.joining(consensus.Change{Node: witness, Role: consensus.Witness})...); err != nil {
		t.Fatal(err)
	}
	n.until(time.Minute, "the witness is staged", func() bool {
		return slices.ContainsFunc(n.nodes[nodeA].Members(), func(m consensus.Member) bool { return m.ID == witness && !m.Role.Votes() })
	})
	n.crash(nodeA)
	n.restart(nodeA)
	n.drop = func(from, _ uint64, msg []byte) bool { return from == witness && msg[0] == kindStatus }
	n.until(time.Minute, "it leads again", func() bool { return n.ready() == n.nodes[nodeA] })
	n.run(5 * time.Second)

	a := n.nodes[nodeA]
	if _, err := a.ChangeMembers(n.joining(consensus.Change{Node: witness, Role: consensus.Voter}, consensus.Change{Node: nodeA, Remove: true})...); !errors.Is(err, ErrWitnessRole) {
		t.Fatalf("a staged witness made a voter: %v", err)
	}
	if _, err := a.ChangeMembers(consensus.Change{Node: laptop, Raft: laptop, Role: consensus.Witness}); !errors.Is(err, ErrTooManyVotes) {
		t.Fatalf("a second witness added beside a staged one: %v", err)
	}
	n.changed(consensus.Change{Node: witness, Role: consensus.Witness})
	n.until(time.Minute, "the witness applies its role", func() bool { return slices.Contains(roles(w.Members()), member(witness, consensus.Witness)) })
	if w.Stopped() {
		t.Fatal("the witness stopped")
	}
}

// addWitness makes a Node run as a witness, not yet a member.
func (n *net) addWitness(id, snapEvery uint64) *Node {
	n.t.Helper()
	cfg := Config{Self: id, Network: testNetwork, Witness: true, Dir: n.t.TempDir(), Store: &memStore{}, Transport: endpoint{n, id}, Clock: n,
		Plugin: func(h consensus.Host) consensus.Plugin { return raft.New(h, raft.LAN) },
		Go:     func(f func()) { f() }, SnapEvery: snapEvery}
	w, err := New(context.Background(), cfg)
	if err != nil {
		n.t.Fatal(err)
	}
	n.t.Cleanup(w.Stop)
	n.ids, n.nodes[id], n.cfgs[id] = append(n.ids, id), w, cfg
	slices.Sort(n.ids)
	return w
}

// A witness replaced by another past a snapshot: the new one, staged
// while the old one still votes, catches up from a snapshot naming both,
// and the replacement completes.
func TestAWitnessIsReplacedPastASnapshot(t *testing.T) {
	n := newNet(t, nodeA)
	n.cfgs[nodeA] = withSnapEvery(n.cfgs[nodeA], 4)
	n.nodes[nodeA].cfg.SnapEvery = 4
	n.form(voter(nodeA))
	n.until(time.Minute, "it leads", func() bool { return n.ready() != nil })
	ep := n.nodes[nodeA].Status().Epoch
	if err := n.addWitness(witness, 4).Join(ep, []consensus.Member{voter(nodeA), member(witness, consensus.Witness)}); err != nil {
		t.Fatal(err)
	}
	n.run(2 * time.Second)
	n.changed(consensus.Change{Node: witness, Role: consensus.Witness})
	for i := range 12 {
		n.mustPut(nodeA, fmt.Sprint("k", i), "v")
	}
	w2 := n.addWitness(laptop, 4)
	if err := w2.Join(ep, []consensus.Member{voter(nodeA), member(laptop, consensus.Witness)}); err != nil {
		t.Fatal(err)
	}
	n.run(2 * time.Second)
	n.changed(consensus.Change{Node: witness, Remove: true}, consensus.Change{Node: laptop, Role: consensus.Witness})
	n.mustPut(nodeA, "after", "v")
	n.until(time.Minute, "the new witness applies the write", func() bool { return w2.Applied() >= n.nodes[nodeA].Applied() })
}

// A witness's role is known from the configuration, not only from its
// gossip: a leader restarted, hearing the witness's appends answered and
// not its status, does not make it a voter.
func TestAWitnessIsKnownAfterARestart(t *testing.T) {
	n := newNet(t, nodeA)
	n.form(voter(nodeA))
	n.until(time.Minute, "it leads", func() bool { return n.ready() != nil })
	if err := n.addWitness(witness, 0).Join(n.nodes[nodeA].Status().Epoch, []consensus.Member{voter(nodeA), member(witness, consensus.Witness)}); err != nil {
		t.Fatal(err)
	}
	n.run(2 * time.Second)
	n.changed(consensus.Change{Node: witness, Role: consensus.Witness})
	n.crash(nodeA)
	n.restart(nodeA)
	n.drop = func(from, _ uint64, msg []byte) bool { return from == witness && msg[0] == kindStatus }
	n.until(time.Minute, "it leads again", func() bool { return n.ready() == n.nodes[nodeA] })
	n.run(5 * time.Second)
	if _, err := n.nodes[nodeA].ChangeMembers(n.joining(consensus.Change{Node: witness, Role: consensus.Voter}, consensus.Change{Node: nodeA, Remove: true})...); !errors.Is(err, ErrWitnessRole) {
		t.Fatalf("a witness made the sole voter: %v", err)
	}
}

// A staged witness replaced by another, after the leader that staged it
// restarted, leaves with the new one's staging: the configuration never
// holds two staged witnesses, and the replacement completes past a
// snapshot.
func TestAStagedWitnessIsReplacedAfterARestart(t *testing.T) {
	n := newNet(t, nodeA)
	n.cfgs[nodeA] = withSnapEvery(n.cfgs[nodeA], 4)
	n.nodes[nodeA].cfg.SnapEvery = 4
	n.form(voter(nodeA))
	n.until(time.Minute, "it leads", func() bool { return n.ready() != nil })
	ep := n.nodes[nodeA].Status().Epoch
	if err := n.addWitness(witness, 4).Join(ep, []consensus.Member{voter(nodeA), member(witness, consensus.Witness)}); err != nil {
		t.Fatal(err)
	}
	n.run(2 * time.Second)
	n.drop = func(from, _ uint64, _ []byte) bool { return from == witness }
	if _, err := n.nodes[nodeA].ChangeMembers(n.joining(consensus.Change{Node: witness, Role: consensus.Witness})...); err != nil {
		t.Fatal(err)
	}
	n.until(time.Minute, "the witness is staged", func() bool {
		return slices.Contains(roles(n.nodes[nodeA].Members()), member(witness, consensus.StagedWitness))
	})
	n.crash(nodeA)
	n.restart(nodeA)
	n.until(time.Minute, "it leads again", func() bool { return n.ready() == n.nodes[nodeA] })
	for i := range 12 {
		n.mustPut(nodeA, fmt.Sprint("k", i), "v")
	}
	w2 := n.addWitness(laptop, 4)
	if err := w2.Join(ep, []consensus.Member{voter(nodeA), member(laptop, consensus.Witness)}); err != nil {
		t.Fatal(err)
	}
	n.run(2 * time.Second)
	n.changed(consensus.Change{Node: witness, Remove: true}, consensus.Change{Node: laptop, Role: consensus.Witness})
	n.mustPut(nodeA, "after", "v")
	n.until(time.Minute, "the new witness applies the write", func() bool { return w2.Applied() >= n.nodes[nodeA].Applied() })
}
