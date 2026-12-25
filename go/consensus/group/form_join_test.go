package group

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/openvandra/keywire/go/consensus"
)

var errSaveFailed = errors.New("store: save failed")

type failSaveStore struct {
	Store
	afterDrop func()
}

func (s *failSaveStore) Save(context.Context, Machine) error {
	return errSaveFailed
}

func (s *failSaveStore) Drop(ctx context.Context) error {
	if err := s.Store.Drop(ctx); err != nil {
		return err
	}
	if s.afterDrop != nil {
		s.afterDrop()
	}
	return nil
}

// spyStartPlugin observes Start calls while armed.
type spyStartPlugin struct {
	consensus.Plugin
	armed  *bool
	called *bool
	on     func(consensus.Start)
}

func (p spyStartPlugin) Start(s consensus.Start) error {
	if *p.armed {
		*p.called = true
		if p.on != nil {
			p.on(s)
		}
	}
	return p.Plugin.Start(s)
}

// A Node that voted in a pending join of epoch E under raft id X and
// then forms epoch F in the same Network under a fresh raft id Y must
// retire the pending join before F's WAL checkpoint replaces E's log.
// If Form fails or crashes before saving F's machine, neither restarting
// nor calling Start in the same process may resume the old join on F's
// join=0 WAL and vote a second time in term 5.
func TestFormingRetiresAPendingJoinBeforeReplacingTheLog(t *testing.T) {
	const term = 5
	epE := consensus.Epoch{N: 1, Node: nodeA}
	epF := consensus.Epoch{N: 1, Node: nodeB}
	joinList := []consensus.Member{
		{ID: nodeA, Raft: 101, Role: consensus.Voter},
		{ID: witness, Raft: 103, Role: consensus.Voter},
		{ID: laptop, Raft: 104, Role: consensus.Voter},
		member(nodeB, consensus.Learner),
	}

	for _, tc := range []struct {
		name    string
		restart bool
	}{
		{"Save fails then restart", true},
		{"Save fails then same-process Start", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newNet(t, nodeA, nodeB, witness, laptop)
			baseStore := n.cfgs[nodeB].Store
			fs := &failSaveStore{Store: baseStore}
			cfg := n.cfgs[nodeB]
			cfg.Store = fs
			var node *Node
			armed, forcedObserved := false, false
			innerPlugin := cfg.Plugin
			cfg.Plugin = func(h consensus.Host) consensus.Plugin {
				return spyStartPlugin{
					Plugin: innerPlugin(h),
					armed:  &armed,
					called: &forcedObserved,
					on: func(s consensus.Start) {
						if !s.Force || s.Join != 0 {
							t.Fatalf("unexpected Start args at Form entry: force=%v join=%d", s.Force, s.Join)
						}
						if _, statErr := os.Stat(filepath.Join(cfg.Dir, joinFile)); !errors.Is(statErr, os.ErrNotExist) {
							t.Fatalf("join.json still existed at entry to forced Start: %v", statErr)
						}
						if node.join != nil {
							t.Fatalf("n.join was not cleared before forced Start: %+v", node.join)
						}
					},
				}
			}
			n.cfgs[nodeB] = cfg
			var err error
			node, err = New(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(node.Stop)
			n.nodes[nodeB] = node

			if err := node.Join(epE, joinList); err != nil {
				t.Fatal(err)
			}
			drewX := node.Status().Raft
			if !n.askVote(epE, nodeA, 101, nodeB, drewX, term) {
				t.Fatal("no vote for candidate A in term 5")
			}

			formY, err := node.FormRaftID()
			if err != nil {
				t.Fatal(err)
			}
			if formY == drewX {
				t.Fatalf("drew the same raft id %d", formY)
			}
			// Fail Save after the forced Start has replaced the WAL.
			armed = true
			err = node.Form(context.Background(), epF, []consensus.Member{{ID: nodeB, Raft: formY, Role: consensus.Voter}})
			armed = false
			if !errors.Is(err, errSaveFailed) {
				t.Fatalf("expected Save failure, got %v", err)
			}
			if !forcedObserved {
				t.Fatal("Form did not reach forced Start")
			}
			if _, statErr := os.Stat(filepath.Join(cfg.Dir, joinFile)); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("join.json survived Form's WAL replacement: %v", statErr)
			}

			if tc.restart {
				n.crash(nodeB)
				delete(n.down, nodeB)
				cfg.Store = baseStore
				cfg.Plugin = innerPlugin
				n.cfgs[nodeB] = cfg
				node, err = New(context.Background(), cfg)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(node.Stop)
				n.nodes[nodeB] = node
			}
			if err := node.Start(); !errors.Is(err, ErrNotMember) {
				t.Fatalf("Start after failed Form returned %v; want ErrNotMember (raft=%d epoch=%v)", err, node.Status().Raft, node.Status().Epoch)
			}
			if n.askVote(epE, laptop, 104, nodeB, drewX, term) {
				t.Fatalf("Node B voted twice in term %d under raft id %d after Form replaced the WAL", term, drewX)
			}
		})
	}
}

// If retiring the pending join fails during Form (either removing
// join.json or syncing the directory), Form must abort before the
// consensus plugin can overwrite the WAL, leaving the pending join's
// log and its term 5 vote intact with no vote-loss window.
func TestFormingAbortsBeforeOverwritingWALWhenRetiringJoinFails(t *testing.T) {
	const term = 5
	epE := consensus.Epoch{N: 1, Node: nodeA}
	epF := consensus.Epoch{N: 1, Node: nodeB}
	joinList := []consensus.Member{
		{ID: nodeA, Raft: 101, Role: consensus.Voter},
		{ID: witness, Raft: 103, Role: consensus.Voter},
		{ID: laptop, Raft: 104, Role: consensus.Voter},
		member(nodeB, consensus.Learner),
	}

	for _, tc := range []struct {
		name     string
		failSync bool
	}{
		{"os.Remove fails", false},
		{"syncDir fails", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newNet(t, nodeA, nodeB, witness, laptop)
			cfg := n.cfgs[nodeB]
			armed, startCalled := false, false
			innerPlugin := cfg.Plugin
			cfg.Plugin = func(h consensus.Host) consensus.Plugin {
				return spyStartPlugin{Plugin: innerPlugin(h), armed: &armed, called: &startCalled}
			}
			baseStore := cfg.Store
			joinPath := filepath.Join(cfg.Dir, joinFile)
			var savedJoin []byte
			errSync := errors.New("dir: sync failed")
			fs := &failSaveStore{
				Store: baseStore,
				afterDrop: func() {
					if !armed {
						return
					}
					b, err := os.ReadFile(joinPath)
					if err != nil {
						t.Fatalf("read join.json: %v", err)
					}
					savedJoin = b
					if tc.failSync {
						return
					}
					// Replace join.json with a non-empty directory right after
					// takeFormRaftID and Drop so os.Remove(join.json) fails even
					// under root.
					if err := os.Remove(joinPath); err != nil {
						t.Fatalf("remove join.json: %v", err)
					}
					if err := os.Mkdir(joinPath, 0o700); err != nil {
						t.Fatalf("mkdir join.json: %v", err)
					}
					if err := os.WriteFile(filepath.Join(joinPath, "blocker"), []byte("x"), 0o600); err != nil {
						t.Fatalf("write blocker: %v", err)
					}
				},
			}
			cfg.Store = fs
			n.cfgs[nodeB] = cfg
			node, err := New(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(node.Stop)
			n.nodes[nodeB] = node

			if err := node.Join(epE, joinList); err != nil {
				t.Fatal(err)
			}
			drewX := node.Status().Raft
			if !n.askVote(epE, nodeA, 101, nodeB, drewX, term) {
				t.Fatal("no vote for candidate A in term 5")
			}

			formY, err := node.FormRaftID()
			if err != nil {
				t.Fatal(err)
			}
			if tc.failSync {
				node.syncMembershipDir = func(dir string) error {
					if _, err := os.Stat(filepath.Join(dir, joinFile)); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("join still present at directory sync: %v", err)
					}
					return errSync
				}
			}
			armed = true
			err = node.Form(context.Background(), epF, []consensus.Member{{ID: nodeB, Raft: formY, Role: consensus.Voter}})
			node.syncMembershipDir = syncDir
			armed = false
			if err == nil {
				t.Fatal("Form succeeded though retiring join.json failed")
			}
			if tc.failSync && !errors.Is(err, errSync) {
				t.Fatalf("expected directory sync failure, got %v", err)
			}
			if startCalled {
				t.Fatal("Form called consensus.Start and overwrote the WAL after failing to retire join.json")
			}

			if tc.failSync {
				// join.json was unlinked before syncDir failed, so same-process
				// Start has no pending join and returns ErrNotMember.
				if err := node.Start(); !errors.Is(err, ErrNotMember) {
					t.Fatalf("same-process Start after syncDir failure returned %v; want ErrNotMember", err)
				}
				if n.askVote(epE, laptop, 104, nodeB, drewX, term) {
					t.Fatalf("same-process Start after syncDir failure voted in term %d", term)
				}
				// Even if a power loss rolled back the unsynced unlink of
				// join.json, the WAL was never overwritten so restart keeps the
				// term 5 vote intact.
				if err := os.WriteFile(joinPath, savedJoin, 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				// Restore join.json and confirm same-process Start resumes the
				// untouched WAL without losing the term 5 vote.
				if err := os.RemoveAll(joinPath); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(joinPath, savedJoin, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := node.Start(); err != nil {
					t.Fatalf("same-process Start after failed retire: %v", err)
				}
				if got := node.Status().Raft; got != drewX {
					t.Fatalf("same-process Start raft id = %d; want %d", got, drewX)
				}
				if n.askVote(epE, laptop, 104, nodeB, drewX, term) {
					t.Fatalf("same-process Start lost the term %d vote under raft id %d", term, drewX)
				}
			}

			n.crash(nodeB)
			delete(n.down, nodeB)
			cfg.Store = baseStore
			cfg.Plugin = innerPlugin
			n.cfgs[nodeB] = cfg
			node, err = New(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(node.Stop)
			n.nodes[nodeB] = node
			if err := node.Start(); err != nil {
				t.Fatalf("restart Start after failed retire: %v", err)
			}
			if got := node.Status().Raft; got != drewX {
				t.Fatalf("restart Start raft id = %d; want %d", got, drewX)
			}
			if n.askVote(epE, laptop, 104, nodeB, drewX, term) {
				t.Fatalf("restart Start lost the term %d vote under raft id %d", term, drewX)
			}
		})
	}
}
