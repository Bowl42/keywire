package group

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/openvandra/keywire/go/consensus"
)

// joinFile records a join whose snapshot has not arrived: a restart
// before it resumes the join.
const joinFile = "join.json"

// ErrNotInConfiguration is a join or a formation whose members do not
// include this Node.
var ErrNotInConfiguration = errors.New("group: the configuration does not include this Node")

type joinState struct {
	Epoch   consensus.Epoch    `json:"epoch"`
	Members []consensus.Member `json:"members"`
	// Nonce is the raft id this join drew for this Node, and names the
	// join in the log formatted for it.
	Nonce uint64 `json:"nonce"`
}

// Join starts this Node as a new member of a group whose leader will
// add it: its plugin waits, with an empty log, for the snapshot. The
// machine it held is dropped first, so its ledger answers nothing in the
// new group and it is not fresh until the snapshot is installed.
func (n *Node) Join(epoch consensus.Epoch, members []consensus.Member) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !slices.ContainsFunc(members, func(m consensus.Member) bool { return m.ID == n.cfg.Self }) {
		return ErrNotInConfiguration
	}
	// This Node joins under a raft id never used: the one its join draws,
	// whatever the list says. Every other member is named by its own.
	raft, err := consensus.NewRaftID()
	if err != nil {
		return err
	}
	members = slices.Clone(members)
	for i := range members {
		if members[i].ID == n.cfg.Self {
			members[i].Raft = raft
		}
	}
	if err := Validate(members); err != nil {
		return err
	}
	if err := asked(members); err != nil {
		return err
	}
	if err := n.asWitness(members, false); err != nil {
		return err
	}
	n.cons.Stop()
	n.volatile()
	// Dropped before the join is recorded: a Node that stops between the
	// two holds neither and joins again.
	err = n.cfg.Store.Drop(context.Background())
	if err != nil {
		return err
	}
	n.m, n.lastSnap, n.snapBytes = nil, 0, 0
	if err := n.recordNetwork(); err != nil {
		return err
	}
	if err := n.forgetHashes(); err != nil {
		return err
	}
	if err := n.recordJoin(joinState{Epoch: epoch, Members: members, Nonce: raft}); err != nil {
		return err
	}
	return n.cons.Start(consensus.Start{Dir: n.cfg.Dir, Epoch: epoch, Self: n.cfg.Self, Members: members, Force: true, Join: raft})
}

// resumeJoin starts the plugin on the join's log. A crash after the join
// was recorded and before the log was formatted for it leaves the log of
// the group this Node left, even of the same epoch: the plugin formats a
// log not formatted for this join again. With no log at all, the one
// formatted for the join may be lost, and with it a vote given under
// the join's raft id: the join goes on under a new one, recorded before
// a log is formatted for it. A leader that staged the old one stages
// the Node again when it is added again.
func (n *Node) resumeJoin() error {
	if err := n.asWitness(n.join.Members, false); err != nil {
		return err
	}
	err := n.cons.Start(consensus.Start{Dir: n.cfg.Dir, Epoch: n.join.Epoch, Self: n.cfg.Self, Members: n.join.Members, Join: n.join.Nonce})
	if !errors.Is(err, consensus.ErrLostState) {
		return err
	}
	raft, err := consensus.NewRaftID()
	if err != nil {
		return err
	}
	js := joinState{Epoch: n.join.Epoch, Members: slices.Clone(n.join.Members), Nonce: raft}
	for i := range js.Members {
		if js.Members[i].ID == n.cfg.Self {
			js.Members[i].Raft = raft
		}
	}
	if err := n.recordJoin(js); err != nil {
		return err
	}
	return n.cons.Start(consensus.Start{Dir: n.cfg.Dir, Epoch: js.Epoch, Self: n.cfg.Self, Members: js.Members, Force: true, Join: raft})
}

// recordJoin writes the join a restart resumes, whole or not at all.
func (n *Node) recordJoin(js joinState) error {
	b, err := json.Marshal(js)
	if err != nil {
		return err
	}
	if err := writeSynced(filepath.Join(n.cfg.Dir, joinFile), b); err != nil {
		return err
	}
	n.join = &js
	return nil
}

// loadJoin reads a join a restart is to resume; one whose machine was
// stored is finished.
func (n *Node) loadJoin() error {
	b, err := os.ReadFile(filepath.Join(n.cfg.Dir, joinFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if n.m != nil {
		return n.joined()
	}
	var js joinState
	if err := json.Unmarshal(b, &js); err != nil {
		return err
	}
	if err := Validate(js.Members); err != nil {
		return fmt.Errorf("group: the join recorded: %w", err)
	}
	n.join = &js
	return nil
}

// joined ends a join once its machine is stored, or before a formation
// replaces its log: the removal is synced so a restart does not resume
// a join whose log is gone.
func (n *Node) joined() error {
	err := os.Remove(filepath.Join(n.cfg.Dir, joinFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	was := n.join != nil
	n.join = nil
	if err == nil || was {
		return n.syncMembershipDir(n.cfg.Dir)
	}
	return nil
}
