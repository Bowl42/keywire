package roster

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"slices"
	"time"

	"github.com/Bowl42/keywire/go/internal/domain"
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

// lostGrants are copies of the admitted members, services and owners whose grants
// would stop counting with only active as owners, but for target, with
// no seq, or the one a service's must be above: whoever signs them gives
// each its own.
func (s *State) lostGrants(active map[[32]byte]bool, target [32]byte, now time.Time) []*wirepb.RecordPayload {
	var grants []*wirepb.RecordPayload
	for _, member := range s.Members(now) {
		a := s.admitted[member.NoiseKey]
		if !active[a.record.signer] {
			grants = append(grants, unsequenced(a.record.p))
		}
	}
	for _, v := range s.Services(now) {
		if v.Conflict || active[v.Signer] {
			continue
		}
		// The copy must rank above what the owners left signed for the
		// service, or a Noise key it replaced would be admitted again.
		grant := unsequenced(s.admitted[v.NoiseKey].record.p)
		for _, r := range s.records {
			if r.p.Kind == wirepb.RecordKind_RECORD_KIND_SERVICE && active[r.signer] && [32]byte(r.p.SubjectSigningKey) == v.SigningKey {
				grant.Seq = max(grant.Seq, r.p.Seq)
			}
		}
		grants = append(grants, grant)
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
		grants = append(grants, unsequenced(best.p))
	}
	return grants
}

func unsequenced(p *wirepb.RecordPayload) *wirepb.RecordPayload {
	c := proto.Clone(p).(*wirepb.RecordPayload)
	c.Seq = 0
	return c
}

// RetireGrants returns the records signer signs to retire the genesis
// owner (SignGrants signs them): copies of the members only the genesis
// signed, a revoke of the genesis Noise key where one fits, the
// genesis-retire pinning the genesis-signed owner-add of every owner it
// added directly, and last the Network's name if the genesis signed it,
// carrying the seq it must rank above. It refuses once retired, as a
// signer's second genesis-retire would void its first, and where no
// owner would be left or signer would not be one.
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
	noise := [32]byte(s.graph.genesis.p.SubjectNoiseKey)
	if !s.Revoked(noise) && countRevokes(s.records) < MaxRevokes {
		grants = append(grants, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_REVOKE, SubjectNoiseKey: noise[:]})
	}
	grants = append(grants, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_GENESIS_RETIRE, SubjectSigningKey: root[:], PinnedOwnerAdds: pins})
	// The Network's name, last: it need only rank above the names of
	// the owners left, whose seq it then takes, not above the genesis
	// key's, whatever that signed.
	if r := s.networkRecord(); r != nil && r.signer == root {
		var above uint64
		for _, n := range s.records {
			if n.p.Kind == wirepb.RecordKind_RECORD_KIND_NETWORK && active[n.signer] {
				above = max(above, n.p.Seq)
			}
		}
		grants = append(grants, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_NETWORK, Seq: above, Name: r.p.Name})
	}
	return grants, nil
}

// SignGrants signs the records of a removal or retirement in order, each
// seq above the last (from lastSeq, the signer's highest) and at least
// now, and returns them with the highest seq used. A record that carries
// a seq already is signed above it. What the batch exists for (an
// owner-remove, a genesis-retire, a revoke) must sign; a grant carried
// over (a member, a service, an owner-add, the Network's name) that cannot
// is left out, so that no record another key signed, however its seq or
// expiry was chosen, holds the batch off: a member or service is renewed for at most the
// lifetime its new seq allows, and a grant whose seq would pass 2^53-1
// is dropped.
func SignGrants(priv ed25519.PrivateKey, network [32]byte, grants []*wirepb.RecordPayload, lastSeq uint64, now time.Time, ds ...domain.Domain) ([][]byte, uint64, error) {
	nowMs := uint64(max(0, now.UnixMilli()))
	records := make([][]byte, 0, len(grants))
	for _, g := range grants {
		p := proto.Clone(g).(*wirepb.RecordPayload)
		carried := p.Kind == wirepb.RecordKind_RECORD_KIND_MEMBER || p.Kind == wirepb.RecordKind_RECORD_KIND_OWNER_ADD || p.Kind == wirepb.RecordKind_RECORD_KIND_NETWORK || p.Kind == wirepb.RecordKind_RECORD_KIND_SERVICE
		seq := NextSeq(lastSeq, nowMs)
		if p.Seq != 0 {
			seq = max(seq, p.Seq+1)
		}
		if seq > MaxInteger {
			if carried {
				continue
			}
			return nil, lastSeq, fail(CodeRange)
		}
		p.Seq = seq
		if life := lifetime(p.Kind); life != 0 {
			p.ExpiresMs = min(p.ExpiresMs, seq+uint64(life.Milliseconds()), MaxInteger)
		}
		env, err := Sign(priv, network, p, ds...)
		if err != nil {
			if carried {
				continue
			}
			return nil, lastSeq, err
		}
		records = append(records, env)
		lastSeq = seq
	}
	return records, lastSeq, nil
}
