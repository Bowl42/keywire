package group

import (
	"maps"
	"slices"
	"testing"
	"time"
)

// An answer to a read asked before a restart, arriving late, answers no
// read asked after it: the follower would serve an older state than a
// majority committed.
func TestALateAnswerFromBeforeARestartAnswersNoNewRead(t *testing.T) {
	n := threeMembers(t, false)
	f := nodeB
	if n.leader().cfg.Self == nodeB {
		f = nodeA
	}
	n.mustPut(n.leader().cfg.Self, "k", "old")
	n.until(time.Minute, "the follower applies it", func() bool { return n.value(f, "k") == "old" })

	node := n.nodes[f]
	if _, err := node.startRead("k"); err != nil {
		t.Fatal(err)
	}
	node.mu.Lock()
	late, index := slices.Collect(maps.Keys(node.reads))[0], node.m.Applied()
	node.mu.Unlock()

	n.crash(f)
	n.restart(f)
	node = n.nodes[f]
	n.until(time.Minute, "the follower knows its leader", func() bool { return node.Status().Leader != 0 })
	n.partition(f)
	n.mustPut(n.leader().cfg.Self, "k", "new")
	r, err := node.startRead("k")
	if err != nil {
		t.Fatal(err)
	}
	node.mu.Lock()
	node.readIndex(late, index)
	node.mu.Unlock()
	select {
	case <-r.done:
		t.Fatalf("a new read answered %q from a late answer", decodeEntry(r.entry).Value)
	default:
	}
}
