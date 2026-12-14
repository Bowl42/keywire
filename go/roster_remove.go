package keywire

import (
	"fmt"
	"slices"

	"github.com/Bowl42/keywire/go/internal/roster"
	"github.com/Bowl42/keywire/go/internal/wirepb"
)

// RemoveOwner publishes the removal and replacement grants together.
// Removing the genesis owner retires it (spec/roster.md, Retirement): its
// grants stop counting but for the owner-adds of the owners it added
// directly, kept as they are now; this can be done once in a Network's
// life, and only from an owner whose chain does not go only through it.
func (r *Roster) RemoveOwner(s Signer, signing [32]byte) error {
	r.mu.Lock()
	changed, err := r.removeOwner(s, signing)
	watchers := r.notifications(changed && err == nil)
	r.mu.Unlock()
	for _, notify := range watchers {
		notify()
	}
	return err
}

func (r *Roster) removeOwner(s Signer, signing [32]byte) (bool, error) {
	now := r.now()
	var grants []*wirepb.RecordPayload
	var err error
	if r.state.IsGenesis(signing) {
		grants, err = r.state.RetireGrants(s.Public(), now)
	} else {
		grants, err = r.state.RemovalGrants(s.Public(), signing, now)
		grants = append(grants, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_OWNER_REMOVE, SubjectSigningKey: signing[:]})
	}
	if err != nil {
		return false, err
	}
	renames := slices.ContainsFunc(grants, func(p *wirepb.RecordPayload) bool { return p.Kind == wirepb.RecordKind_RECORD_KIND_NETWORK })
	seq := r.issued[s.Public()]
	for _, d := range r.state.Digests() {
		// A name taken over must supersede the name learned from any
		// other owner, as Grant's rename does.
		if d.Signer == s.Public() || renames {
			seq = max(seq, d.MaxSeq)
		}
	}
	records := make([][]byte, 0, len(grants))
	for _, p := range grants {
		seq = roster.NextSeq(seq, uint64(max(0, now.UnixMilli())))
		p.Seq = seq
		env, err := roster.Sign(s.private, [32]byte(r.id), p, r.domain)
		if err != nil {
			return false, err
		}
		records = append(records, env)
	}
	next := *r.state
	result, err := next.Apply(records, now)
	if err != nil {
		return false, err
	}
	for _, input := range result.Results {
		if !input.Accepted {
			return false, fmt.Errorf("keywire: owner removal rejected: %s", input.Code)
		}
	}
	if err := r.store.Save(next.Records()); err != nil {
		return false, err
	}
	r.state = &next
	r.issued[s.Public()] = seq
	return result.Changed, nil
}
