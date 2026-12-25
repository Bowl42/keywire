package nodekit

import (
	"fmt"
	"slices"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/roster"
)

// MaxEndpoints bounds a Node record's endpoints, and so MergeEndpoints'
// result.
const MaxEndpoints = roster.MaxEndpoints

// MergeEndpoints merges lists into a record's endpoints: each list in its
// order, the lists in the order given, each URL once (as exact strings,
// at its first place), and at most MaxEndpoints, so the lists' order is
// their priority. Every entry must be a URL keywire.ValidEndpoint takes:
// an invalid one is an error, naming it by list and index, and the caller
// filters what it may not want to publish. It allocates only the result.
func MergeEndpoints(lists ...[]string) ([]string, error) {
	for l, list := range lists {
		for i, u := range list {
			if !keywire.ValidEndpoint(u) {
				return nil, fmt.Errorf("nodekit: endpoint %d of list %d is not a ws or wss URL keywire takes", i, l)
			}
		}
	}
	var out []string
	for _, list := range lists {
		for _, u := range list {
			if len(out) == MaxEndpoints {
				return out, nil
			}
			if !slices.Contains(out, u) {
				out = append(out, u)
			}
		}
	}
	return out, nil
}
