package group

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/consensus"
)

// joinCrash fails the plugin's first forced start when fail is set, as a
// crash while it formats its log does, and compacts only when asked.
type joinCrash struct {
	failFormat
	compacts bool
}

func (j joinCrash) Compact(ref consensus.SnapshotRef) error {
	if !j.compacts {
		return consensus.ErrBusy
	}
	return j.failFormat.Compact(ref)
}

// A Node that stops at any step of a join, after leaving a group of its
// own whose log was compacted or not, restarts either as no member or in
// the group it joins: never on the log of the group it left.
func TestAJoinCutShortAtAnyStep(t *testing.T) {
	ep := consensus.Epoch{N: 2, Node: nodeB}
	members := []consensus.Member{voter(nodeB), member(nodeA, consensus.Learner)}
	for _, c := range []struct {
		step     string
		compacts bool
	}{
		{"before the join is recorded", true},
		{"before the log is formatted", false},
		{"before the log is formatted", true},
		{"after the log is formatted", true},
	} {
		n, fail := newNet(t, nodeA), false
		cfg := n.cfgs[nodeA]
		inner := cfg.Plugin
		cfg.Plugin = func(h consensus.Host) consensus.Plugin { return joinCrash{failFormat{inner(h), &fail}, c.compacts} }
		n.cfgs[nodeA] = cfg
		node, err := New(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(node.Stop)
		n.nodes[nodeA] = node
		n.form(voter(nodeA))
		n.until(time.Minute, "it leads", func() bool { return n.ready() != nil })
		n.mustPut(nodeA, "k", "v")
		if c.step == "before the join is recorded" {
			// The join's file cannot be written: a directory is in its way.
			if err := os.Mkdir(filepath.Join(cfg.Dir, joinFile+".tmp"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		fail = c.step == "before the log is formatted"
		err = n.nodes[nodeA].Join(ep, members)
		if (err == nil) != (c.step == "after the log is formatted") {
			t.Fatalf("%s: join: %v", c.step, err)
		}
		n.crash(nodeA)
		if node, err = New(context.Background(), cfg); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(node.Stop)
		err = node.Start()
		switch got := node.Status().Epoch; {
		case c.step == "before the join is recorded":
			if err == nil || node.Member() {
				t.Fatalf("%s: restarted as a member, in epoch %v", c.step, got)
			}
		case err != nil || got != ep || node.Member():
			t.Fatalf("%s (compacted %v): restarted in epoch %v (%v), member %v; joined %v", c.step, c.compacts, got, err, node.Member(), ep)
		}
	}
}

// A Node that joins again the epoch it was removed from, and stops before
// its log is formatted for that join, restarts on the join, not on the
// log it held in that epoch.
func TestARejoinOfTheSameEpochCutShortIsNotTheOldLog(t *testing.T) {
	n, fail := newNet(t, nodeA), false
	cfg := n.cfgs[nodeA]
	inner := cfg.Plugin
	cfg.Plugin = func(h consensus.Host) consensus.Plugin { return failFormat{inner(h), &fail} }
	n.cfgs[nodeA] = cfg
	node, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(node.Stop)
	n.nodes[nodeA] = node
	n.form(voter(nodeA))
	n.until(time.Minute, "it leads", func() bool { return n.ready() != nil })
	n.mustPut(nodeA, "k", "v")
	ep := node.Status().Epoch
	members := []consensus.Member{voter(nodeB), member(nodeA, consensus.Learner)}
	fail = true
	if err := node.Join(ep, members); err == nil {
		t.Fatal("the format did not fail")
	}
	n.crash(nodeA)
	if node, err = New(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(node.Stop)
	if err := node.Start(); err != nil {
		t.Fatal(err)
	}
	if got := node.Members(); !sameMembers(roles(got), members) || node.Member() {
		t.Fatalf("restarted on the log it left: members %v, member %v", got, node.Member())
	}
}

// A join resumed on a Node now run as a witness is refused when the
// join gives it another role.
func TestAResumedJoinChecksTheWitness(t *testing.T) {
	n := newNet(t, nodeA)
	if err := n.nodes[nodeA].Join(consensus.Epoch{N: 2, Node: nodeB}, []consensus.Member{voter(nodeB), member(nodeA, consensus.Learner)}); err != nil {
		t.Fatal(err)
	}
	n.crash(nodeA)
	cfg := n.cfgs[nodeA]
	cfg.Witness = true
	node, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(node.Stop)
	if err := node.Start(); err == nil {
		t.Fatal("a witness resumed a join as a learner")
	}
}
