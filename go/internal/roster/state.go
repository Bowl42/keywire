// Package roster verifies and merges signed membership records without I/O.
package roster

import (
	"bytes"
	"slices"
	"time"

	"github.com/openvandra/keywire/go/internal/domain"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

type Role uint8

const (
	RoleMember Role = 1
	RoleOwner  Role = 2
	// RoleService is 4: 3 is the public RoleGuest, which no roster admits.
	RoleService Role = 4
)

type Owner struct {
	SigningKey [32]byte
	NoiseKey   [32]byte
	// NodeID names the Node in the Network, whatever its keys.
	NodeID    [NodeIDSize]byte
	Name      string
	Meta      []byte
	Endpoints []string
	Relays    []string
	// RelayIDs are the relay ids of Relays, in its order, or none.
	RelayIDs [][RelayIDSize]byte
	// Conflict means another owner has the same NodeID: neither is
	// admitted until one is removed.
	Conflict bool
}

// Service is a Node that serves one application. It is never an owner: it
// signs only a node record of itself, tokens and statements.
type Service struct {
	SigningKey [32]byte
	NoiseKey   [32]byte
	NodeID     [NodeIDSize]byte
	// App is the application it serves, as the owner that signed it decided.
	App  string
	Name string
	// Meta is its node record's, or its service record's without one.
	Meta      []byte
	Endpoints []string
	Relays    []string
	RelayIDs  [][RelayIDSize]byte
	ExpiresMs uint64
	Seq       uint64
	Signer    [32]byte
	// Conflict means an owner or another service has the same NodeID: this
	// one is not admitted.
	Conflict bool
}

type Member struct {
	NoiseKey  [32]byte
	Name      string
	Meta      []byte
	ExpiresMs uint64
	Seq       uint64
	Signer    [32]byte
	Temporary bool
	// SigningKey is the key the member signs statements with, zero for
	// none.
	SigningKey [32]byte
	// App is the application the device belongs to, as the owner that
	// signed it decided, or empty for none.
	App string
}

type InputResult struct {
	Accepted bool
	Code     Code
	// Changed means this input added a record that survived retention.
	Changed bool
}

type Result struct {
	// Results follows input order. An oversized batch fails before allocation.
	Results []InputResult
	Changed bool
}

type admission struct {
	role    Role
	name    string
	expires uint64
	record  *record
}

// State owns its envelopes and returns copies. It is not safe for concurrent use.
// Admission caches are rebuilt on Apply; Admit only compares the cached expiry.
type State struct {
	domain   domain.Domain
	network  [32]byte
	records  []*record
	graph    ownership
	admitted map[[32]byte]admission
	owners   []Owner
	services []Service
}

func New(network [32]byte, ds ...domain.Domain) *State {
	return &State{network: network, domain: domain.Choose(ds)}
}

func (s *State) Records() [][]byte {
	records := make([][]byte, len(s.records))
	for i, r := range s.records {
		records[i] = bytes.Clone(r.envelope)
	}
	return records
}

func (s *State) Admit(noiseKey [32]byte, now time.Time) (Role, string, bool) {
	a, ok := s.admitted[noiseKey]
	if !ok || a.role != RoleOwner && !fresh(a.expires, now, MemberGrace) {
		return 0, "", false
	}
	return a.role, a.name, true
}

// Rank orders the owner-adds of one signing key: the higher, by seq and
// then by record id, is the one the roster takes.
type Rank struct {
	Seq uint64
	ID  [32]byte
}

// Above reports whether a is higher than b.
func (a Rank) Above(b Rank) bool {
	if a.Seq != b.Seq {
		return a.Seq > b.Seq
	}
	return bytes.Compare(a.ID[:], b.ID[:]) > 0
}

// OwnerRank is the signing key of the owner noiseKey is admitted as, and
// the rank of the owner-add that admits it.
func (s *State) OwnerRank(noiseKey [32]byte) (signing [32]byte, rank Rank, ok bool) {
	a, ok := s.admitted[noiseKey]
	if !ok || a.role != RoleOwner {
		return signing, rank, false
	}
	return [32]byte(a.record.p.SubjectSigningKey), Rank{Seq: a.record.p.Seq, ID: a.record.id}, true
}

// Node is an owner or a service as the record that admits it makes it.
type Node struct {
	SigningKey [32]byte
	NodeID     [NodeIDSize]byte
	// Rank is the record's among those of one signing key and role.
	Rank Rank
	// ExpiresMs ends a service, zero for an owner.
	ExpiresMs uint64
}

// Node is the Node noiseKey is admitted as at now, owner or service.
func (s *State) Node(noiseKey [32]byte, now time.Time) (Node, bool) {
	role, _, ok := s.Admit(noiseKey, now)
	if !ok || role == RoleMember {
		return Node{}, false
	}
	a := s.admitted[noiseKey]
	p := a.record.p
	return Node{SigningKey: [32]byte(p.SubjectSigningKey), NodeID: [NodeIDSize]byte(p.NodeId), Rank: Rank{Seq: p.Seq, ID: a.record.id}, ExpiresMs: a.expires}, true
}

// ServiceSeq is the highest seq of the service records of signing the active
// owners signed, 0 for none: a new one counts only above it.
func (s *State) ServiceSeq(signing [32]byte) uint64 {
	var seq uint64
	for _, r := range s.records {
		if r.p.Kind == wirepb.RecordKind_RECORD_KIND_SERVICE && s.graph.active[r.signer] && [32]byte(r.p.SubjectSigningKey) == signing {
			seq = max(seq, r.p.Seq)
		}
	}
	return seq
}

// Owners are the active owners, and never a service: who calls it takes
// them for Nodes that may sign membership.
func (s *State) Owners() []Owner {
	owners := slices.Clone(s.owners)
	for i := range owners {
		owners[i].Endpoints = slices.Clone(owners[i].Endpoints)
		owners[i].Relays = slices.Clone(owners[i].Relays)
		owners[i].RelayIDs = slices.Clone(owners[i].RelayIDs)
	}
	return owners
}

// Services are the services that count at now, by signing key, those in
// conflict included.
func (s *State) Services(now time.Time) []Service {
	services := make([]Service, 0, len(s.services))
	for _, v := range s.services {
		if !fresh(v.ExpiresMs, now, MemberGrace) {
			continue
		}
		v.Meta = bytes.Clone(v.Meta)
		v.Endpoints = slices.Clone(v.Endpoints)
		v.Relays = slices.Clone(v.Relays)
		v.RelayIDs = slices.Clone(v.RelayIDs)
		services = append(services, v)
	}
	return services
}

// App is the application the record admitting noiseKey at now names, empty
// for none, for an owner and for a key not admitted.
func (s *State) App(noiseKey [32]byte, now time.Time) string {
	role, _, ok := s.Admit(noiseKey, now)
	if !ok || role == RoleOwner {
		return ""
	}
	return s.admitted[noiseKey].record.p.App
}

// taken is how much of MaxMembers and MaxServices the records of s take at
// now: the Noise keys and the signing keys that a record of an active owner
// makes a member or a service until it expires, whether it is admitted yet
// or not. One kept out now, by a NodeID or a Noise key another record holds
// or by a higher record, may be admitted later with nobody signing anything
// more. What is left out never is: a revoked Noise key, and an owner's
// signing key, removed or not. So the count only shrinks as time passes, and
// as keys are revoked and owners removed.
func (s *State) taken(now time.Time) (members, services int) {
	revoked := make(map[[32]byte]bool)
	for _, r := range s.records {
		if r.p.Kind == wirepb.RecordKind_RECORD_KIND_REVOKE && s.graph.ever[r.signer] {
			revoked[[32]byte(r.p.SubjectNoiseKey)] = true
		}
	}
	noise, signing := make(map[[32]byte]bool), make(map[[32]byte]bool)
	for _, r := range s.records {
		member := r.p.Kind == wirepb.RecordKind_RECORD_KIND_MEMBER
		if !member && r.p.Kind != wirepb.RecordKind_RECORD_KIND_SERVICE {
			continue
		}
		if !s.graph.active[r.signer] || !fresh(r.p.ExpiresMs, now, MemberGrace) || revoked[[32]byte(r.p.SubjectNoiseKey)] {
			continue
		}
		if member {
			noise[[32]byte(r.p.SubjectNoiseKey)] = true
		} else if key := [32]byte(r.p.SubjectSigningKey); !s.graph.ever[key] {
			signing[key] = true
		}
	}
	return len(noise), len(signing)
}

// crowds reports whether s holds more members or services than a roster
// takes, and more than it did as old. Where old held too many already, as a
// stored roster may, what takes a key away is still merged.
func (s *State) crowds(old *State, now time.Time) bool {
	members, services := s.taken(now)
	if members <= MaxMembers && services <= MaxServices {
		return false
	}
	oldMembers, oldServices := old.taken(now)
	return members > max(MaxMembers, oldMembers) || services > max(MaxServices, oldServices)
}

func (s *State) Members(now time.Time) []Member {
	members := make([]Member, 0)
	for noise, a := range s.admitted {
		if a.role != RoleMember || !fresh(a.expires, now, MemberGrace) {
			continue
		}
		m := Member{NoiseKey: noise, Name: a.name, Meta: a.record.p.Meta, ExpiresMs: a.expires, Signer: a.record.signer, Seq: a.record.p.Seq, Temporary: a.record.p.Temporary, App: a.record.p.App}
		if len(a.record.p.SubjectSigningKey) == 32 {
			m.SigningKey = [32]byte(a.record.p.SubjectSigningKey)
		}
		members = append(members, m)
	}
	slices.SortFunc(members, func(a, b Member) int { return bytes.Compare(a.NoiseKey[:], b.NoiseKey[:]) })
	return members
}

func fresh(expires uint64, now time.Time, grace time.Duration) bool {
	cutoff := now.Add(-grace).UnixMilli()
	return cutoff < 0 || expires > uint64(cutoff)
}

// dropped reports whether retention lets r go: a member MemberRetention
// after it expires, a service that long after the latest it could, going by
// its seq. The highest record of a service, which alone counts, so stays
// until every lower one has expired, and none takes its place, however soon
// it expires itself.
func dropped(r *record, now time.Time) bool {
	switch r.p.Kind {
	case wirepb.RecordKind_RECORD_KIND_MEMBER:
		return tooOld(r.p.ExpiresMs, now)
	case wirepb.RecordKind_RECORD_KIND_SERVICE:
		return tooOld(r.p.Seq+uint64(MaxServiceLifetime.Milliseconds()), now)
	}
	return false
}

func tooOld(expires uint64, now time.Time) bool {
	cutoff := now.Add(-MemberRetention).UnixMilli()
	return cutoff > 0 && expires < uint64(cutoff)
}

func higher(a, b *record, expiry bool) bool {
	if b == nil {
		return true
	}
	if expiry && a.p.ExpiresMs != b.p.ExpiresMs {
		return a.p.ExpiresMs > b.p.ExpiresMs
	}
	if a.p.Seq != b.p.Seq {
		return a.p.Seq > b.p.Seq
	}
	return bytes.Compare(a.id[:], b.id[:]) > 0
}

// Revoked reports whether a record of an owner, present or past, revokes
// noiseKey.
func (s *State) Revoked(noiseKey [32]byte) bool {
	for _, r := range s.records {
		if r.p.Kind == wirepb.RecordKind_RECORD_KIND_REVOKE && s.graph.ever[r.signer] && [32]byte(r.p.SubjectNoiseKey) == noiseKey {
			return true
		}
	}
	return false
}
