package group

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/consensus"
	"github.com/openvandra/keywire/go/consensus/raft"
)

// A sole voter whose plugin's log fails stops with it: it is not fresh
// and answers no write, until it is restarted.
func TestAFailedLogStopsTheKernel(t *testing.T) {
	n := newNet(t)
	var h consensus.Host
	cfg := Config{Self: nodeA, Network: testNetwork, Dir: t.TempDir(), Store: &memStore{}, Transport: endpoint{n, nodeA}, Clock: n,
		Plugin: func(host consensus.Host) consensus.Plugin { h = host; return raft.New(host, raft.LAN) },
		Go:     func(f func()) { f() }}
	node, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(node.Stop)
	n.ids, n.nodes[nodeA], n.cfgs[nodeA] = []uint64{nodeA}, node, cfg
	n.form(voter(nodeA))
	n.until(time.Minute, "it leads", func() bool { return node.Ready() })
	if !node.Fresh() {
		t.Fatal("a sole voter is fresh")
	}
	node.mu.Lock()
	node.cons.Stop()
	h.Failed(errors.New("log: disk gone"))
	node.mu.Unlock()
	if !node.Stopped() || node.Fresh() {
		t.Fatalf("after its log failed: stopped %v, fresh %v", node.Stopped(), node.Fresh())
	}
	if _, err := node.Write(context.Background(), testProposal{Command: put("k", "v")}.Encode()); !errors.Is(err, ErrStopped) {
		t.Fatalf("a write after its log failed: %v", err)
	}
	n.crash(nodeA)
	n.restart(nodeA)
	n.mustPut(nodeA, "k", "v")
}
