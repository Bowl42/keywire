package group

import (
	"errors"
	"os"
	"path/filepath"
)

// networkFile names the Network the group in this directory is of.
const networkFile = "network"

// ofNetwork reports whether the group in the directory, if any, is of
// this Node's Network.
func (n *Node) ofNetwork() (bool, error) {
	b, err := os.ReadFile(filepath.Join(n.cfg.Dir, networkFile))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil && string(b) == n.cfg.Network, err
}

// recordNetwork records this Node's Network before a group is formed or
// joined in it.
func (n *Node) recordNetwork() error {
	if n.cfg.Network == "" {
		return errors.New("group: no Network to record the group under")
	}
	return writeSynced(filepath.Join(n.cfg.Dir, networkFile), []byte(n.cfg.Network))
}
