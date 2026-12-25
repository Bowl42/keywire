package roster

import (
	"bytes"
	"slices"

	"github.com/openvandra/keywire/go/internal/wirepb"
)

func (s *State) rebuild() {
	s.graph = discover(s.records)
	s.admitted = make(map[[32]byte]admission)
	revoked := make(map[[32]byte]bool)
	blocked := make(map[[32]byte]bool)
	adds := make(map[[32]byte]*record)
	nodes := make(map[[32]byte]*record)
	members := make(map[[32]byte]*record)
	services := make(map[[32]byte]*record)
	for _, r := range s.records {
		// A node record speaks for its signer alone, and counts once that is
		// an active owner or an admitted service.
		if r.p.Kind == wirepb.RecordKind_RECORD_KIND_NODE {
			if higher(r, nodes[r.signer], false) {
				nodes[r.signer] = r
			}
			continue
		}
		if r.p.Kind == wirepb.RecordKind_RECORD_KIND_REVOKE && s.graph.ever[r.signer] {
			revoked[[32]byte(r.p.SubjectNoiseKey)] = true
		}
		if r.p.Kind == wirepb.RecordKind_RECORD_KIND_OWNER_ADD && s.graph.ever[r.signer] && s.graph.removed[[32]byte(r.p.SubjectSigningKey)] {
			blocked[[32]byte(r.p.SubjectNoiseKey)] = true
		}
		// Records of active owners count, and once the genesis owner is
		// retired, the genesis owner-adds a retirement pinned.
		if counted := s.graph.active[r.signer] || r.p.Kind == wirepb.RecordKind_RECORD_KIND_OWNER_ADD && s.graph.pinned[r.id]; !counted {
			continue
		}
		switch r.p.Kind {
		case wirepb.RecordKind_RECORD_KIND_OWNER_ADD:
			key := [32]byte(r.p.SubjectSigningKey)
			if higher(r, adds[key], false) {
				adds[key] = r
			}
		case wirepb.RecordKind_RECORD_KIND_SERVICE:
			key := [32]byte(r.p.SubjectSigningKey)
			if !s.graph.ever[key] && higher(r, services[key], false) {
				services[key] = r
			}
		case wirepb.RecordKind_RECORD_KIND_MEMBER:
			key := [32]byte(r.p.SubjectNoiseKey)
			if higher(r, members[key], true) {
				members[key] = r
			}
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
			owner.RelayIDs = relayIDs(node.p)
		}
		s.owners = append(s.owners, owner)
		named[owner.NodeID]++
	}
	for noise := range revoked {
		blocked[noise] = true
	}
	for i := range s.owners {
		blocked[s.owners[i].NoiseKey] = true
	}
	s.admitServices(services, nodes, blocked, named)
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

// admitServices admits the services of records, the highest of each signing
// key, but for a Noise key in blocked (revoked, or an owner's) and a NodeID
// owners has. It runs after the members, whose place a service takes.
func (s *State) admitServices(records, nodes map[[32]byte]*record, blocked map[[32]byte]bool, owners map[[NodeIDSize]byte]int) {
	holders := make(map[[32]byte]*record, len(records))
	for _, r := range records {
		noise := [32]byte(r.p.SubjectNoiseKey)
		if !blocked[noise] && higher(r, holders[noise], false) {
			holders[noise] = r
		}
	}
	named := make(map[[NodeIDSize]byte]int, len(holders))
	for _, r := range holders {
		named[[NodeIDSize]byte(r.p.NodeId)]++
	}
	for noise, r := range holders {
		v := Service{SigningKey: [32]byte(r.p.SubjectSigningKey), NoiseKey: noise, NodeID: [NodeIDSize]byte(r.p.NodeId), App: r.p.App,
			Name: r.p.Name, Meta: r.p.Meta, ExpiresMs: r.p.ExpiresMs, Seq: r.p.Seq, Signer: r.signer}
		if node := nodes[v.SigningKey]; node != nil {
			v.Name = node.p.Name
			v.Meta = node.p.Meta
			v.Endpoints = node.p.Endpoints
			v.Relays = node.p.Relays
			v.RelayIDs = relayIDs(node.p)
		}
		v.Conflict = owners[v.NodeID] > 0 || named[v.NodeID] > 1
		s.services = append(s.services, v)
		if v.Conflict {
			delete(s.admitted, noise)
			continue
		}
		s.admitted[noise] = admission{role: RoleService, name: v.Name, expires: v.ExpiresMs, record: r}
	}
	slices.SortFunc(s.services, func(a, b Service) int { return bytes.Compare(a.SigningKey[:], b.SigningKey[:]) })
}

func relayIDs(p *wirepb.RecordPayload) [][RelayIDSize]byte {
	var ids [][RelayIDSize]byte
	for _, id := range p.RelayIds {
		ids = append(ids, [RelayIDSize]byte(id))
	}
	return ids
}
