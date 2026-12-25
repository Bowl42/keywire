package roster

import (
	"bytes"
	"crypto/sha256"
	"slices"
	"time"

	"github.com/openvandra/keywire/go/internal/domain"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

func (s *State) Apply(envs [][]byte, now time.Time) (Result, error) {
	return s.apply(envs, now, MaxBatch, nil, false)
}

// ApplyWhole is Apply for as many envelopes as a roster holds: those of an
// owner's removal, or of one roster sync, which may fit only all together.
func (s *State) ApplyWhole(envs [][]byte, now time.Time) (Result, error) {
	return s.apply(envs, now, MaxRecords, nil, false)
}

// MergeOrder parts envs, which do not fit together, into those to merge one
// after the other: owner-adds, then owner-removes and genesis-retires, then
// revokes, and last the rest, what cannot be read included. So members,
// services, Node records and names past a limit hold off no record that takes
// a key away. Others still may: revokes that together are more than
// MaxRevokes, as each part is merged whole, a batch at a time, and an
// owner-add that itself passes a limit holds off those it came with.
func MergeOrder(envs [][]byte) [4][][]byte {
	var parts [4][][]byte
	for _, env := range envs {
		part := 3
		if len(env) >= MinEnvelopeSize && len(env) <= MaxEnvelopeSize {
			if p, err := scan(env[EnvelopeHeaderSize:]); err == nil {
				switch p.Kind {
				case wirepb.RecordKind_RECORD_KIND_OWNER_ADD:
					part = 0
				case wirepb.RecordKind_RECORD_KIND_OWNER_REMOVE, wirepb.RecordKind_RECORD_KIND_GENESIS_RETIRE:
					part = 1
				case wirepb.RecordKind_RECORD_KIND_REVOKE:
					part = 2
				}
			}
		}
		parts[part] = append(parts[part], env)
	}
	return parts
}

// ApplyRevocations is Apply for a guest roster: a record of any kind but
// revoke, owner-add, owner-remove and genesis-retire is rejected CodeKind.
func (s *State) ApplyRevocations(envs [][]byte, now time.Time) (Result, error) {
	return s.apply(envs, now, MaxBatch, revocationKind, false)
}

// Clone returns a State that Apply changes apart from s.
func (s *State) Clone() *State {
	c := *s
	c.records = slices.Clone(s.records)
	return &c
}

// RevocationKind reports whether a guest roster holds records of kind k.
func revocationKind(k wirepb.RecordKind) bool {
	return k == wirepb.RecordKind_RECORD_KIND_REVOKE || k == wirepb.RecordKind_RECORD_KIND_OWNER_ADD || k == wirepb.RecordKind_RECORD_KIND_OWNER_REMOVE || k == wirepb.RecordKind_RECORD_KIND_GENESIS_RETIRE
}

// Restore verifies a complete stored roster, including grants before their parents.
// Restore replays stored envelopes at now in one merge bounded by storage
// limits. Members and services past their retention are dropped; any other refusal
// fails the whole restore, as storage holds only what was accepted. More members
// or services than a merge takes are no refusal: a clock set back since they
// were stored, or a version that counted them otherwise, would leave the
// device without its roster.
func Restore(network [32]byte, envs [][]byte, now time.Time, ds ...domain.Domain) (*State, Result, error) {
	return restore(network, envs, now, nil, ds...)
}

// RestoreRevocations is Restore for a stored guest roster: every record
// must be a revoke, owner-add, owner-remove or genesis-retire.
func RestoreRevocations(network [32]byte, envs [][]byte, now time.Time, ds ...domain.Domain) (*State, Result, error) {
	return restore(network, envs, now, revocationKind, ds...)
}

func restore(network [32]byte, envs [][]byte, now time.Time, only func(wirepb.RecordKind) bool, ds ...domain.Domain) (*State, Result, error) {
	size := 0
	for _, env := range envs {
		size += len(env)
		if size > MaxRosterSize {
			return nil, Result{}, fail(CodeLimit)
		}
	}
	s := New(network, ds...)
	result, err := s.apply(envs, now, MaxRecords, only, true)
	if err != nil {
		return nil, result, err
	}
	for _, r := range result.Results {
		if !r.Accepted && r.Code != "" && r.Code != CodeExpired {
			return nil, result, fail(r.Code)
		}
	}
	return s, result, nil
}

// apply merges envs. With only, a record of a kind it does not report is
// rejected; stored envs may hold more members and services than a roster
// takes (Restore).
func (s *State) apply(envs [][]byte, now time.Time, limit int, only func(wirepb.RecordKind) bool, stored bool) (Result, error) {
	if len(envs) > limit {
		return Result{}, fail(CodeLimit)
	}
	result := Result{Results: make([]InputResult, len(envs))}
	held := make(map[[32]byte]*record, len(s.records)+len(envs))
	for _, r := range s.records {
		held[r.id] = r
	}
	candidates := slices.Clone(s.records)
	inputs := make([]*record, len(envs))
	// lapsed are the service records refused as expired: a node record they
	// came with is dropped with them, not refused, so that a stored roster
	// still loads.
	var lapsed []*record
	duplicates := make([]bool, len(envs))
	for i, env := range envs {
		if len(env) >= MinEnvelopeSize && len(env) <= MaxEnvelopeSize {
			if r, exists := held[sha256.Sum256(env)]; exists {
				inputs[i] = r
				duplicates[i] = true
				continue
			}
		}
		r, err := parse(env, s.network, s.domain)
		if err == nil && only != nil && !only(r.p.Kind) {
			err = fail(CodeKind)
		}
		if err == nil {
			err = s.semantic(r, now)
		}
		if err != nil {
			result.Results[i].Code = err.(*Error).Code
			if result.Results[i].Code == CodeExpired && r.p.Kind == wirepb.RecordKind_RECORD_KIND_SERVICE {
				lapsed = append(lapsed, r)
			}
			continue
		}
		inputs[i] = r
		held[r.id] = r
		candidates = append(candidates, r)
	}
	g := discover(candidates)
	serving := make(map[[32]byte]bool)
	for _, records := range [][]*record{candidates, lapsed} {
		for _, r := range records {
			if r.p.Kind == wirepb.RecordKind_RECORD_KIND_SERVICE && g.ever[r.signer] {
				serving[[32]byte(r.p.SubjectSigningKey)] = true
			}
		}
	}
	accepted := make(map[[32]byte]*record, len(candidates))
	for _, r := range s.records {
		accepted[r.id] = r
	}
	for i, r := range inputs {
		if r == nil {
			continue
		}
		_, existing := findRecord(s.records, r.id)
		// All a service may sign in a roster is its own node record.
		own := r.p.Kind == wirepb.RecordKind_RECORD_KIND_NODE && serving[r.signer]
		if !g.ever[r.signer] && !own && !existing {
			result.Results[i].Code = CodeNotOwner
			continue
		}
		result.Results[i].Accepted = true
		accepted[r.id] = r
	}
	merged := make([]*record, 0, len(accepted))
	for _, r := range accepted {
		merged = append(merged, r)
	}
	retained := retain(merged, g, now)
	next := New(s.network, s.domain)
	next.records = retained
	next.rebuild()
	if len(next.graph.ever) > MaxOwners || len(retained) > MaxRecords || next.serviceRecords() > MaxServiceRecords || countRevokes(retained) > MaxRevokes || !stored && next.crowds(s, now) {
		for i, r := range inputs {
			if r == nil || !result.Results[i].Accepted {
				continue
			}
			if _, exists := findRecord(s.records, r.id); !exists {
				result.Results[i] = InputResult{Code: CodeLimit}
			}
		}
		return result, fail(CodeLimit)
	}
	result.Changed = !sameRecords(s.records, retained)
	for i, r := range inputs {
		if r != nil && result.Results[i].Accepted && !duplicates[i] {
			_, result.Results[i].Changed = findRecord(retained, r.id)
		}
	}
	*s = *next
	return result, nil
}

func (s *State) semantic(r *record, now time.Time) error {
	switch r.p.Kind {
	case wirepb.RecordKind_RECORD_KIND_OWNER_ADD:
		if r.signer == [32]byte(r.p.SubjectSigningKey) && NetworkID(r.signer, s.domain) != s.network {
			return fail(CodeGenesis)
		}
	case wirepb.RecordKind_RECORD_KIND_OWNER_REMOVE:
		if NetworkID([32]byte(r.p.SubjectSigningKey), s.domain) == s.network {
			return fail(CodeGenesis)
		}
	case wirepb.RecordKind_RECORD_KIND_GENESIS_RETIRE:
		if r.signer == [32]byte(r.p.SubjectSigningKey) || NetworkID([32]byte(r.p.SubjectSigningKey), s.domain) != s.network {
			return fail(CodeGenesis)
		}
	}
	if dropped(r, now) {
		return fail(CodeExpired)
	}
	return nil
}

func sameRecords(a, b []*record) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].id != b[i].id {
			return false
		}
	}
	return true
}

func findRecord(records []*record, id [32]byte) (*record, bool) {
	i, ok := slices.BinarySearchFunc(records, id, func(r *record, id [32]byte) int { return bytes.Compare(r.id[:], id[:]) })
	if !ok {
		return nil, false
	}
	return records[i], true
}

// serviceRecords is how many records are of services: those that make them
// and the node records they sign.
func (s *State) serviceRecords() int {
	n := 0
	for _, r := range s.records {
		if r.p.Kind == wirepb.RecordKind_RECORD_KIND_SERVICE || r.p.Kind == wirepb.RecordKind_RECORD_KIND_NODE && !s.graph.ever[r.signer] {
			n++
		}
	}
	return n
}

func countRevokes(records []*record) int {
	n := 0
	for _, r := range records {
		if r.p.Kind == wirepb.RecordKind_RECORD_KIND_REVOKE {
			n++
		}
	}
	return n
}
