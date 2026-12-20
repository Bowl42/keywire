package group

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Bowl42/keywire/go/consensus"
)

// failFormat fails the plugin's first forced start, as a crash while it
// formats its log does.
type failFormat struct {
	consensus.Plugin
	fail *bool
}

func (f failFormat) Start(s consensus.Start) error {
	if *f.fail && s.Force {
		*f.fail = false
		return errors.New("log: disk gone")
	}
	return f.Plugin.Start(s)
}

// A Node that stopped while forming is no member after it restarts, so
// forming again works; it never holds a machine whose log names nobody.
func TestAFormationCutShortFormsAgain(t *testing.T) {
	n := newNet(t, nodeA)
	cfg, fail := n.cfgs[nodeA], true
	inner := cfg.Plugin
	cfg.Plugin = func(h consensus.Host) consensus.Plugin { return failFormat{inner(h), &fail} }
	n.cfgs[nodeA] = cfg
	node, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(node.Stop)
	members := []consensus.Member{voter(nodeA)}
	if node.Form(context.Background(), consensus.Epoch{N: 1, Node: nodeA}, members) == nil {
		t.Fatal("formed though its log failed")
	}
	node.Stop()
	if node, err = New(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(node.Stop)
	if node.Member() {
		t.Fatalf("restarted as a member with %v", node.Members())
	}
	n.nodes[nodeA] = node
	if err := node.Form(context.Background(), consensus.Epoch{N: 1, Node: nodeA}, members); err != nil {
		t.Fatal(err)
	}
	n.until(time.Minute, "it leads", func() bool { return n.ready() != nil })
	n.mustPut(nodeA, "k", "v")
}

// A Node that held a group of another Network and stopped while forming
// one of its own is no member after it restarts: the other Network's
// state is never taken for the new one's.
func TestAFormationOverAnotherNetworksGroupCutShort(t *testing.T) {
	n := newNet(t, nodeA)
	n.form(voter(nodeA))
	n.until(time.Minute, "it leads", func() bool { return n.ready() != nil })
	n.mustPut(nodeA, "k", "v")
	n.crash(nodeA)
	cfg, fail := n.cfgs[nodeA], true
	cfg.Network = "another"
	inner := cfg.Plugin
	cfg.Plugin = func(h consensus.Host) consensus.Plugin { return failFormat{inner(h), &fail} }
	node, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(node.Stop)
	if node.Form(context.Background(), consensus.Epoch{N: 1, Node: nodeA}, []consensus.Member{voter(nodeA)}) == nil {
		t.Fatal("formed though its log failed")
	}
	node.Stop()
	if node, err = New(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(node.Stop)
	if node.Member() {
		t.Fatalf("restarted as a member of the new Network with the other one's state: %v", node.Members())
	}
}
