package group

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A Node whose state got ahead of its log, as a crash between installing
// a snapshot and logging it leaves it, catches up through a leader's
// older snapshot, which its state already contains, and goes on applying
// without going back.
func TestAStateAheadOfItsLogCatchesUpThroughAnOlderSnapshot(t *testing.T) {
	c := laptop
	n := newNet(t, nodeA, nodeB, c)
	for _, id := range []uint64{nodeA, nodeB} {
		n.cfgs[id] = withSnapEvery(n.cfgs[id], 8)
		n.nodes[id].cfg.SnapEvery = 8
	}
	n.form(voter(nodeA), voter(nodeB), voter(c))
	// A leads until it goes down, so the leader after it learns from C
	// what its log holds: one that led all along would remember C acked
	// entries the cut log no longer has, which no crash can cause.
	n.lead(nodeA)
	n.mustPut(n.ready().cfg.Self, "k0", "v")
	n.until(time.Minute, "the Node applies", func() bool { return n.nodes[c].Applied() > 0 })
	dir := n.cfgs[c].Dir
	early := map[string][]byte{}
	walFiles := func() []string {
		ents, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".wal") {
				names = append(names, e.Name())
			}
		}
		return names
	}
	for _, name := range walFiles() {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		early[name] = b
	}
	b := n.nodes[nodeB]
	for i := 1; ; i++ {
		if i > 200 {
			t.Fatal("no snapshot on the leader's side behind the Node's state")
		}
		n.mustPut(n.ready().cfg.Self, fmt.Sprint("k", i), "v")
		n.until(time.Minute, "all apply", func() bool { return n.nodes[c].Applied() == b.Applied() })
		if s := b.cons.Snapshot().Index; s >= 16 && s < b.Applied() {
			break
		}
	}
	ahead := n.nodes[c].Applied()

	// The Node's log loses what came after its early records; its state
	// keeps everything applied.
	n.crash(c)
	for _, name := range walFiles() {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range early {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	n.crash(nodeA)
	n.restart(c)
	watch := func() {
		if a := n.nodes[c].Applied(); a < ahead {
			t.Fatalf("the Node went back from %d to %d", ahead, a)
		}
	}
	n.until(time.Minute, "a leader", func() bool { watch(); return n.ready() != nil })
	n.mustPut(n.ready().cfg.Self, "after", "v")
	n.until(time.Minute, "the Node applies past its state", func() bool {
		watch()
		return n.value(c, "after") == "v"
	})
}
