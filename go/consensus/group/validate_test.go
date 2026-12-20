package group

import (
	"errors"
	"testing"

	"github.com/Bowl42/keywire/go/consensus"
)

// A configuration that lists a member twice, or gives one no known role,
// is refused.
func TestValidateRefusesDuplicatesAndUnknownRoles(t *testing.T) {
	for name, ms := range map[string][]consensus.Member{
		"twice":        {voter(nodeA), voter(nodeA), member(witness, consensus.Witness)},
		"unknown role": {voter(nodeA), member(nodeB, consensus.Role(9))},
	} {
		if err := Validate(ms); !errors.Is(err, ErrBadMember) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
