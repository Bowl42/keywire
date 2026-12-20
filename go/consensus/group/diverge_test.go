package group

import (
	"bytes"
	"testing"
	"time"
)

// A state that differs at an index no multiple of the hash period is
// found once the members are idle there, and a restart does not forget
// it. A Node outside the group cannot make a member think it diverged.
func TestDivergenceFoundWhenIdleAndKeptAcrossRestarts(t *testing.T) {
	n := threeMembers(t, false)
	n.mustPut(n.ready().cfg.Self, "k", "aaaa")
	n.until(time.Minute, "every member applies it", func() bool { return n.value(nodeA, "k") == "aaaa" && n.value(nodeB, "k") == "aaaa" })
	n.run(3 * time.Second)

	a := n.nodes[nodeA]
	a.mu.Lock()
	a.compare(laptop, status{Epoch: a.m.Epoch(), Applied: a.m.Applied(), Hashes: map[uint64][32]byte{a.m.Applied(): {1}}})
	a.mu.Unlock()
	if a.Diverged() {
		t.Fatal("a Node outside the group set a divergence")
	}

	n.crash(nodeB)
	rows := n.cfgs[nodeB].Store.(*memStore).rows
	for id, b := range rows {
		rows[id] = bytes.ReplaceAll(b, []byte("YWFhYQ=="), []byte("YmJiYg=="))
	}
	// B hashes the state it loads, not trusting the hash it saved before
	// the damage.
	n.restart(nodeB)
	n.until(time.Minute, "the divergence is found", func() bool { return n.nodes[nodeA].Diverged() })
	n.crash(nodeA)
	n.restart(nodeA)
	if !n.nodes[nodeA].Diverged() || n.nodes[nodeA].Fresh() {
		t.Fatal("a restart forgot the divergence")
	}
}
