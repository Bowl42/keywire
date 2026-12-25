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
	// Conflict means another owner has the same NodeID: neither is
	// admitted until one is removed.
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
	if !ok || a.role == RoleMember && !fresh(a.expires, now, MemberGrace) {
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

func (s *State) Owners() []Owner {
	owners := slices.Clone(s.owners)
	for i := range owners {
		owners[i].Endpoints = slices.Clone(owners[i].Endpoints)
		owners[i].Relays = slices.Clone(owners[i].Relays)
	}
	return owners
}

func (s *State) memberCount(now time.Time) int {
	n := 0
	for _, a := range s.admitted {
		if a.role == RoleMember && fresh(a.expires, now, MemberGrace) {
			n++
		}
	}
	return n
}

func (s *State) Members(now time.Time) []Member {
	members := make([]Member, 0)
	for noise, a := range s.admitted {
		if a.role != RoleMember || !fresh(a.expires, now, MemberGrace) {
			continue
		}
		m := Member{NoiseKey: noise, Name: a.name, Meta: a.record.p.Meta, ExpiresMs: a.expires, Signer: a.record.signer, Seq: a.record.p.Seq, Temporary: a.record.p.Temporary}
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
