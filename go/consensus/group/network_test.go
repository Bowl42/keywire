package group

import (
	"context"
	"errors"
	"testing"
)

// A Node that formed a group alone and then joined another Network holds
// no group of that Network: it is neither a member nor fresh.
func TestAGroupOfAnotherNetworkIsNone(t *testing.T) {
	n := newNet(t, nodeA)
	n.form(voter(nodeA))
	n.leader()
	n.crash(nodeA)
	cfg := n.cfgs[nodeA]
	cfg.Network = "another"
	node, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(node.Stop)
	if err := node.Start(); !errors.Is(err, ErrNotMember) {
		t.Fatalf("started the other Network's group: %v", err)
	}
	if node.Member() || node.Fresh() {
		t.Fatalf("member %v, fresh %v in a group of another Network", node.Member(), node.Fresh())
	}
}
