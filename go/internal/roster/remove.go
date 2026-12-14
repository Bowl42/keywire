package roster

import (
	"bytes"
	"errors"
	"slices"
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
	root := s.graph.genesis.signer
	pinned := s.graph.pinned
	if target == root {
		pinned = s.allGenesisAdds()
	}
	active := make(map[[32]byte]bool)
	s.graph.close(root, active, excluded, pinned)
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
			if r.p.Kind == wirepb.RecordKind_RECORD_KIND_OWNER_ADD && [32]byte(r.p.SubjectSigningKey) == owner.SigningKey && (s.graph.active[r.signer] || r.signer == root && (pinned == nil || pinned[r.id])) && higher(r, best, false) {
				best = r
			}
		}
		grants = append(grants, proto.Clone(best.p).(*wirepb.RecordPayload))
	}
	if r := s.networkRecord(); r != nil && !active[r.signer] {
		grants = append(grants, proto.Clone(r.p).(*wirepb.RecordPayload))
	}
	// When retiring genesis, re-sign any existing OWNER_REMOVE whose only signer
	// was genesis so previously removed owners stay removed once genesis's
	// OWNER_REMOVE records stop counting.
	if target == root {
		nonRootRemoved := make(map[[32]byte]bool)
		for _, r := range s.records {
			if r.p.Kind == wirepb.RecordKind_RECORD_KIND_OWNER_REMOVE && r.signer != root && s.graph.ever[r.signer] {
				nonRootRemoved[[32]byte(r.p.SubjectSigningKey)] = true
			}
		}
		var reRemove [][32]byte
		for key := range s.graph.removed {
			if key != root && !nonRootRemoved[key] {
				reRemove = append(reRemove, key)
			}
		}
		slices.SortFunc(reRemove, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
		for _, key := range reRemove {
			k := key
			grants = append(grants, &wirepb.RecordPayload{
				Kind:              wirepb.RecordKind_RECORD_KIND_OWNER_REMOVE,
				SubjectSigningKey: k[:],
			})
		}
	}
	// When removing the owner (or its ancestor) who signed the active
	// GENESIS_RETIRE, re-sign GENESIS_RETIRE under signer so genesis stays
	// retired once target's retirement record loses standing.
	if s.graph.retire != nil && target != root && !active[s.graph.retire.signer] {
		grants = append(grants, s.RemovalRecord(root))
	}
	return grants, nil
}

// RemovalRecord returns the unsigned removal payload for target: a v2
// RECORD_KIND_GENESIS_RETIRE pinning all genesis-signed owner-adds currently in
// the roster (including those for previously removed owners so Restore() and
// sticky revocations remain consistent) when target is the genesis owner, or a
// v1 RECORD_KIND_OWNER_REMOVE otherwise.
func (s *State) RemovalRecord(target [32]byte) *wirepb.RecordPayload {
	if NetworkID(target, s.domain) == s.network {
		pinned := s.allGenesisAdds()
		ids := make([][]byte, 0, len(pinned))
		for id := range pinned {
			b := id
			ids = append(ids, b[:])
		}
		slices.SortFunc(ids, bytes.Compare)
		return &wirepb.RecordPayload{
			Kind:              wirepb.RecordKind_RECORD_KIND_GENESIS_RETIRE,
			SubjectSigningKey: target[:],
			AcceptedOwnerAdds: ids,
		}
	}
	return &wirepb.RecordPayload{
		Kind:              wirepb.RecordKind_RECORD_KIND_OWNER_REMOVE,
		SubjectSigningKey: target[:],
	}
}

func (s *State) allGenesisAdds() map[[32]byte]bool {
	pinned := make(map[[32]byte]bool)
	if s.graph.genesis == nil {
		return pinned
	}
	root := s.graph.genesis.signer
	for _, r := range s.graph.adds[root] {
		subject := [32]byte(r.p.SubjectSigningKey)
		if subject != root {
			pinned[r.id] = true
		}
	}
	return pinned
}
