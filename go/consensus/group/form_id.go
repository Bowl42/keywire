package group

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/openvandra/keywire/go/consensus"
)

// formFile keeps the raft id this Node drew to form a group under, until
// a Form takes it.
const formFile = "form.json"

// ErrFormRaftID is a Form whose list does not name this Node under the
// raft id it drew to form under, the one FormRaftID gives.
var ErrFormRaftID = errors.New("group: the list does not name this Node under the raft id it drew to form under: collect each member's raft id again")

type formState struct {
	Raft uint64 `json:"raft"`
}

// FormRaftID is the raft id this Node forms a group under: drawn when
// first asked for, and kept, synced, until a Form takes it. The person
// forming a group collects each member's and lists it. A Form takes it
// whether it formed or not, so a raft id that may have voted, in a log
// since lost or replaced, is never formed under again.
func (n *Node) FormRaftID() (uint64, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if id, ok, err := n.formRaftID(); err != nil {
		return 0, err
	} else if ok {
		// A previous rename may be visible even if its directory sync failed.
		if err := n.syncMembershipDir(n.cfg.Dir); err != nil {
			return 0, err
		}
		return id, nil
	}
	id, err := consensus.NewRaftID()
	if err != nil {
		return 0, err
	}
	if err := n.keepFormRaftID(id); err != nil {
		return 0, err
	}
	return id, nil
}

func (n *Node) keepFormRaftID(id uint64) error {
	b, err := json.Marshal(formState{Raft: id})
	if err != nil {
		return err
	}
	if err := writeRenamed(filepath.Join(n.cfg.Dir, formFile), b); err != nil {
		return err
	}
	return n.syncMembershipDir(n.cfg.Dir)
}

// formRaftID reads the raft id drawn to form under; ok is false if none
// is.
func (n *Node) formRaftID() (id uint64, ok bool, err error) {
	b, err := os.ReadFile(filepath.Join(n.cfg.Dir, formFile))
	if errors.Is(err, os.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	var fs formState
	if err := json.Unmarshal(b, &fs); err != nil {
		return 0, false, fmt.Errorf("group: the raft id drawn to form under: %w", err)
	}
	if !consensus.ValidRaftID(fs.Raft) {
		return 0, false, fmt.Errorf("group: the raft id drawn to form under: %w", consensus.ErrNoRaftID)
	}
	return fs.Raft, true, nil
}

// takeFormRaftID checks that self is named under the raft id this Node
// drew to form under, and forgets it, durably, before a log is
// formatted under it.
func (n *Node) takeFormRaftID(self consensus.Member) error {
	id, ok, err := n.formRaftID()
	if err != nil {
		return err
	}
	if !ok || id != self.Raft {
		return ErrFormRaftID
	}
	if err := os.Remove(filepath.Join(n.cfg.Dir, formFile)); err != nil {
		return err
	}
	return syncDir(n.cfg.Dir)
}
