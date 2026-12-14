package roster

import (
	"bytes"
	"slices"

	"github.com/Bowl42/keywire/go/internal/wirepb"
)

func (s *State) rebuild() {
	s.graph = discover(s.records)
	s.admitted = make(map[[32]byte]admission)
	revoked := make(map[[32]byte]bool)
	blocked := make(map[[32]byte]bool)
	adds := make(map[[32]byte]*record)
	nodes := make(map[[32]byte]*record)
	members := make(map[[32]byte]*record)
	var genesisKey [32]byte
	hasGenesis := s.graph.genesis != nil
	if hasGenesis {
		genesisKey = s.graph.genesis.signer
	}
	for _, r := range s.records {
		if r.p.Kind == wirepb.RecordKind_RECORD_KIND_REVOKE && s.graph.ever[r.signer] {
			revoked[[32]byte(r.p.SubjectNoiseKey)] = true
		}
		// Keep genesis's self-signed owner-add (so its Noise key is blocked on
		// retirement) and its pinned owner-adds (so chains rooted at a retired
		// genesis keep standing while unpinned records from a compromised key
		// are ignored).
		if r.p.Kind == wirepb.RecordKind_RECORD_KIND_OWNER_ADD &&
			(s.graph.active[r.signer] || hasGenesis && r.signer == genesisKey && (r.id == s.graph.genesis.id || s.graph.pinned[r.id])) {
			key := [32]byte(r.p.SubjectSigningKey)
			if higher(r, adds[key], false) {
				adds[key] = r
			}
			continue
		}
		if !s.graph.active[r.signer] {
			continue
		}
		switch r.p.Kind {
		case wirepb.RecordKind_RECORD_KIND_NODE:
			if higher(r, nodes[r.signer], false) {
				nodes[r.signer] = r
			}
		case wirepb.RecordKind_RECORD_KIND_MEMBER:
			key := [32]byte(r.p.SubjectNoiseKey)
			if higher(r, members[key], true) {
				members[key] = r
			}
		}
	}
	for key, r := range adds {
		if s.graph.removed[key] {
			blocked[[32]byte(r.p.SubjectNoiseKey)] = true
		}
	}
	for noise, r := range members {
		if !revoked[noise] && !blocked[noise] {
			s.admitted[noise] = admission{role: RoleMember, name: r.p.Name, expires: r.p.ExpiresMs, record: r}
		}
	}
	named := make(map[[NodeIDSize]byte]int)
	for key := range s.graph.active {
		r := adds[key]
		if r == nil {
			continue
		}
		owner := Owner{SigningKey: key, NoiseKey: [32]byte(r.p.SubjectNoiseKey), NodeID: [NodeIDSize]byte(r.p.NodeId), Name: r.p.Name}
		if node := nodes[key]; node != nil {
			owner.Name = node.p.Name
			owner.Meta = node.p.Meta
			owner.Endpoints = slices.Clone(node.p.Endpoints)
			owner.Relays = slices.Clone(node.p.Relays)
		}
		s.owners = append(s.owners, owner)
		named[owner.NodeID]++
	}
	slices.SortFunc(s.owners, func(a, b Owner) int { return bytes.Compare(a.SigningKey[:], b.SigningKey[:]) })
	for i := range s.owners {
		owner := &s.owners[i]
		owner.Conflict = named[owner.NodeID] > 1
		if revoked[owner.NoiseKey] || owner.Conflict {
			delete(s.admitted, owner.NoiseKey)
			continue
		}
		r := adds[owner.SigningKey]
		a := s.admitted[owner.NoiseKey]
		if a.role != RoleOwner || higher(r, a.record, false) {
			s.admitted[owner.NoiseKey] = admission{role: RoleOwner, name: owner.Name, record: r}
		}
	}
}
