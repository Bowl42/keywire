package group

import (
	"errors"
	"math"
	"testing"

	"github.com/openvandra/keywire/go/consensus"
)

// A configuration that lists a member twice, gives one no known role, or
// a raft id that names no one or one etcd's raft keeps for itself, is
// refused.
func TestValidateRefusesDuplicatesAndUnknownRoles(t *testing.T) {
	for name, ms := range map[string][]consensus.Member{
		"twice":        {voter(nodeA), voter(nodeA), member(witness, consensus.Witness)},
		"unknown role": {voter(nodeA), member(nodeB, consensus.Role(9))},
		"reserved id":  {{ID: nodeA, Raft: math.MaxUint64, Role: consensus.Voter}},
		"no id":        {{ID: nodeA, Role: consensus.Voter}},
	} {
		if err := Validate(ms); !errors.Is(err, ErrBadMember) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
