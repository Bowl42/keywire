package roster

import (
	"bytes"
	"slices"

	"github.com/Bowl42/keywire/go/internal/wirepb"
)

// Revocations is the revocation set a Network guest pushes to the Node it
// is a guest of (spec/guest.md): every retained owner-add, by ascending
// depth of its signer from the genesis signer over ever-owners, then every
// owner-remove, then every revoke, each group by record id. Each record's
// signer is then an ever-owner by the records before it.
func (s *State) Revocations() [][]byte {
	return s.revocations(true)
}

// RevocationsV1 is Revocations without v2 records, for pushing to v1 hosts
// that do not advertise v2 roster support.
func (s *State) RevocationsV1() [][]byte {
	return s.revocations(false)
}

func (s *State) revocations(includeV2 bool) [][]byte {
	depth := map[[32]byte]int{}
	if g := s.graph.genesis; g != nil {
		depth[g.signer] = 0
		queue := [][32]byte{g.signer}
		for i := 0; i < len(queue); i++ {
			for _, r := range s.graph.adds[queue[i]] {
				subject := [32]byte(r.p.SubjectSigningKey)
				if _, ok := depth[subject]; !ok {
					depth[subject] = depth[queue[i]] + 1
					queue = append(queue, subject)
				}
			}
		}
	}
	rank := func(r *record) int {
		switch r.p.Kind {
		case wirepb.RecordKind_RECORD_KIND_OWNER_ADD:
			if d, ok := depth[r.signer]; ok {
				return d
			}
			return MaxOwners
		case wirepb.RecordKind_RECORD_KIND_OWNER_REMOVE, wirepb.RecordKind_RECORD_KIND_GENESIS_RETIRE:
			return MaxOwners + 1
		default:
			return MaxOwners + 2
		}
	}
	var out []*record
	for _, r := range s.records {
		if !revocationKind(r.p.Kind) {
			continue
		}
		if !includeV2 && r.envelope[0] == Version2 {
			continue
		}
		out = append(out, r)
	}
	// s.records is sorted by id, so a stable sort keeps id order within a
	// rank.
	slices.SortStableFunc(out, func(a, b *record) int { return rank(a) - rank(b) })
	envs := make([][]byte, len(out))
	for i, r := range out {
		envs[i] = bytes.Clone(r.envelope)
	}
	return envs
}
