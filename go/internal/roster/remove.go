package roster

import (
	"bytes"
	"errors"
	"slices"
	"time"

	"github.com/Bowl42/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/proto"
)

// IsGenesis reports whether key is the key this Network's id was derived
// from.
func (s *State) IsGenesis(key [32]byte) bool {
	return NetworkID(key, s.domain) == s.network
}

// Retired reports whether the genesis owner has been retired.
func (s *State) Retired() bool { return s.graph.retired }

// Orphaned reports whether the genesis owner has been retired and no
// owner is left: nothing is admitted, and the Network cannot recover.
func (s *State) Orphaned() bool { return s.graph.retired && len(s.graph.active) == 0 }

// RemovalGrants returns the effective grants that lose standing when target is
// removed. It leaves the state and its payloads untouched.
func (s *State) RemovalGrants(signer, target [32]byte, now time.Time) ([]*wirepb.RecordPayload, error) {
	if signer == target {
		return nil, errors.New("cannot remove this Node")
	}
	if s.IsGenesis(target) {
		return nil, errors.New("retire the genesis owner instead")
	}
	if !s.graph.active[target] {
		return nil, errors.New("unknown owner")
	}
	if !s.graph.active[signer] {
		return nil, errors.New("this Node is not an owner")
	}
	excluded := make(map[[32]byte]bool, len(s.graph.removed)+1)
	for key := range s.graph.removed {
		excluded[key] = true
	}
	excluded[target] = true
	active := make(map[[32]byte]bool)
	roots := s.graph.roots
	if !s.graph.retired {
		roots = [][32]byte{s.graph.genesis.signer}
	}
	s.graph.close(roots, active, excluded)
	if !active[signer] {
		return nil, errors.New("remove it from another Node: this Node's chain goes through that owner")
	}
	return s.lostGrants(active, target, now), nil
}

// lostGrants are copies of the admitted members and owners whose grants
// would stop counting with only active as owners, but for target.
func (s *State) lostGrants(active map[[32]byte]bool, target [32]byte, now time.Time) []*wirepb.RecordPayload {
	var grants []*wirepb.RecordPayload
	for _, member := range s.Members(now) {
		a := s.admitted[member.NoiseKey]
		if !active[a.record.signer] {
			grants = append(grants, proto.Clone(a.record.p).(*wirepb.RecordPayload))
		}
	}
	for _, owner := range s.owners {
		if owner.SigningKey == target || active[owner.SigningKey] {
			continue
		}
		var best *record
		for _, r := range s.records {
			if r.p.Kind == wirepb.RecordKind_RECORD_KIND_OWNER_ADD && [32]byte(r.p.SubjectSigningKey) == owner.SigningKey && s.graph.counts(r) && higher(r, best, false) {
				best = r
			}
		}
		grants = append(grants, proto.Clone(best.p).(*wirepb.RecordPayload))
	}
	return grants
}

// RetireGrants returns the records signer signs to retire the genesis
// owner, the genesis-retire last: copies of the grants only the genesis
// signed that would stop counting (admitted members, the Network's name),
// a revoke of the genesis Noise key where one fits, and the
// genesis-retire pinning the genesis-signed owner-add of every owner it
// added directly. It refuses once retired, as a signer's second
// genesis-retire would void its first, and where no owner would be left
// or signer would not be one.
func (s *State) RetireGrants(signer [32]byte, now time.Time) ([]*wirepb.RecordPayload, error) {
	if s.graph.genesis == nil {
		return nil, errors.New("unknown owner")
	}
	root := s.graph.genesis.signer
	if s.graph.retired {
		return nil, errors.New("the genesis owner is already retired")
	}
	if signer == root {
		return nil, errors.New("cannot retire this Node")
	}
	if !s.graph.active[signer] {
		return nil, errors.New("this Node is not an owner")
	}
	top := make(map[[32]byte]*record)
	for _, r := range s.graph.adds[root] {
		subject := [32]byte(r.p.SubjectSigningKey)
		if subject != root && s.graph.active[subject] && higher(r, top[subject], false) {
			top[subject] = r
		}
	}
	pins := make([][]byte, 0, len(top))
	roots := make([][32]byte, 0, len(top))
	for subject, r := range top {
		pins = append(pins, bytes.Clone(r.id[:]))
		roots = append(roots, subject)
	}
	slices.SortFunc(pins, bytes.Compare)
	excluded := make(map[[32]byte]bool, len(s.graph.removed)+1)
	for key := range s.graph.removed {
		excluded[key] = true
	}
	excluded[root] = true
	active := make(map[[32]byte]bool)
	s.graph.close(roots, active, excluded)
	if len(pins) == 0 || len(pins) > MaxPins || !active[signer] {
		return nil, errors.New("retire it from another Node: this Node's chain goes only through the genesis owner")
	}
	grants := s.lostGrants(active, root, now)
	if r := s.networkRecord(); r != nil && r.signer == root {
		grants = append(grants, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_NETWORK, Name: r.p.Name})
	}
	noise := [32]byte(s.graph.genesis.p.SubjectNoiseKey)
	if !s.Revoked(noise) && countRevokes(s.records) < MaxRevokes {
		grants = append(grants, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_REVOKE, SubjectNoiseKey: noise[:]})
	}
	grants = append(grants, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_GENESIS_RETIRE, SubjectSigningKey: root[:], PinnedOwnerAdds: pins})
	return grants, nil
}
