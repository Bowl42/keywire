package group

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// hashesFile keeps the state hashes and a divergence across restarts: a
// restart neither forgets a divergence nor the hashes to find one.
const hashesFile = "hashes.json"

type savedHashes struct {
	Diverged bool                `json:"diverged"`
	Hashes   map[uint64][32]byte `json:"hashes"`
}

func (n *Node) loadHashes() error {
	b, err := os.ReadFile(filepath.Join(n.cfg.Dir, hashesFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var s savedHashes
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	n.diverged = s.Diverged
	if len(s.Hashes) <= keptHashes {
		for i, h := range s.Hashes {
			n.hashes[i] = h
		}
	}
	return nil
}

// saveHashes writes what changed since the last save.
func (n *Node) saveHashes() error {
	if !n.hashesDirty {
		return nil
	}
	b, err := json.Marshal(savedHashes{Diverged: n.diverged, Hashes: n.hashes})
	if err != nil {
		return err
	}
	if err := writeSynced(filepath.Join(n.cfg.Dir, hashesFile), b); err != nil {
		return err
	}
	n.hashesDirty = false
	return nil
}

// forgetHashes drops the hashes and any divergence of a group this Node
// leaves for a new one.
func (n *Node) forgetHashes() error {
	clear(n.hashes)
	n.diverged, n.hashesDirty = false, true
	return n.saveHashes()
}
