package group

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/openvandra/keywire/go/consensus"
)

// A member whose log is gone while its store is not refuses to start:
// an empty log would let it vote again in a term it voted in.
func TestAMemberWithoutItsLogDoesNotStart(t *testing.T) {
	n := threeMembers(t, false)
	n.mustPut(n.ready().cfg.Self, "k", "v")
	n.crash(nodeB)
	wals, err := filepath.Glob(filepath.Join(n.cfgs[nodeB].Dir, "*.wal"))
	if err != nil || len(wals) == 0 {
		t.Fatalf("no log to lose: %v", err)
	}
	for _, w := range wals {
		if err := os.Remove(w); err != nil {
			t.Fatal(err)
		}
	}
	node, err := New(context.Background(), n.cfgs[nodeB])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(node.Stop)
	if err := node.Start(); !errors.Is(err, consensus.ErrLostState) {
		t.Fatalf("started without its log: %v", err)
	}
}
