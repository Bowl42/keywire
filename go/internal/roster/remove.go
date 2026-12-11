package roster

import (
	"errors"
	"time"

	"github.com/Bowl42/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/proto"
)

// RemovalGrants returns the effective grants that lose standing when target is
// removed. It leaves the state and its payloads untouched.
func (s *State) RemovalGrants(signer, target [32]byte, now time.Time) ([]*wirepb.RecordPayload, error) {
	if signer == target {
		return nil, errors.New("cannot remove this Node")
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
	root := s.graph.genesis.signer
	s.graph.close(root, active, excluded)
	if excluded[root] {
		delete(active, root)
	}
	if !active[signer] {
		return nil, errors.New("remove it from another Node: this Node's chain goes through that owner")
	}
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
			if r.p.Kind == wirepb.RecordKind_RECORD_KIND_OWNER_ADD && [32]byte(r.p.SubjectSigningKey) == owner.SigningKey && (s.graph.active[r.signer] || r.signer == root) && higher(r, best, false) {
				best = r
			}
		}
		grants = append(grants, proto.Clone(best.p).(*wirepb.RecordPayload))
	}
	if r := s.networkRecord(); r != nil && !active[r.signer] {
		grants = append(grants, proto.Clone(r.p).(*wirepb.RecordPayload))
	}
	return grants, nil
}
