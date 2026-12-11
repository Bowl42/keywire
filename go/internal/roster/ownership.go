package roster

import (
	"bytes"
	"cmp"
	"maps"
	"slices"

	"github.com/Bowl42/keywire/go/internal/wirepb"
)

type ownership struct {
	genesis *record
	retire  *record
	pinned  map[[32]byte]bool
	ever    map[[32]byte]bool
	removed map[[32]byte]bool
	active  map[[32]byte]bool
	adds    map[[32]byte][]*record
}

func discover(records []*record) ownership {
	g := ownership{
		ever:    make(map[[32]byte]bool),
		removed: make(map[[32]byte]bool),
		active:  make(map[[32]byte]bool),
		adds:    make(map[[32]byte][]*record),
	}
	for _, r := range records {
		if r.p.Kind != wirepb.RecordKind_RECORD_KIND_OWNER_ADD {
			continue
		}
		g.adds[r.signer] = append(g.adds[r.signer], r)
		if r.signer == [32]byte(r.p.SubjectSigningKey) && higher(r, g.genesis, false) {
			g.genesis = r
		}
	}
	if g.genesis == nil {
		return g
	}
	root := g.genesis.signer
	everAll := make(map[[32]byte]bool)
	g.close(root, everAll, nil, nil)

	// Pick the lowest-id self-consistent GENESIS_RETIRE signed by a non-genesis
	// ever-owner whose own chain survives under its pinned genesis owner-adds.
	for _, r := range records {
		if r.p.Kind != wirepb.RecordKind_RECORD_KIND_GENESIS_RETIRE || r.signer == root || !everAll[r.signer] {
			continue
		}
		pinned := pinnedSet(r)
		reachable := make(map[[32]byte]bool)
		g.close(root, reachable, nil, pinned)
		if !reachable[r.signer] {
			continue
		}
		if g.retire == nil || bytes.Compare(r.id[:], g.retire.id[:]) < 0 {
			g.retire = r
			g.pinned = pinned
		}
	}

	g.close(root, g.ever, nil, g.pinned)

	var removes []*record
	allRemoved := make(map[[32]byte]bool)
	if g.retire != nil {
		allRemoved[root] = true
	}
	for _, r := range records {
		if r.p.Kind == wirepb.RecordKind_RECORD_KIND_OWNER_REMOVE && g.ever[r.signer] {
			removes = append(removes, r)
			allRemoved[[32]byte(r.p.SubjectSigningKey)] = true
		}
	}

	allActive := make(map[[32]byte]bool)
	g.close(root, allActive, allRemoved, g.pinned)
	if g.retire != nil {
		delete(allActive, root)
	}
	if len(allActive) > 0 {
		g.removed = allRemoved
		g.active = allActive
		return g
	}

	// Applying every removal would leave no active owner (for example, after
	// genesis retirement, concurrent mutual removal of the last owners). Apply
	// removals in deterministic (seq, id) order, skipping any that would empty
	// the active set, so at least one active owner always remains regardless of
	// merge order.
	slices.SortFunc(removes, func(a, b *record) int {
		if c := cmp.Compare(a.p.Seq, b.p.Seq); c != 0 {
			return c
		}
		return bytes.Compare(a.id[:], b.id[:])
	})
	removed := make(map[[32]byte]bool)
	if g.retire != nil {
		removed[root] = true
	}
	active := make(map[[32]byte]bool)
	g.close(root, active, removed, g.pinned)
	if g.retire != nil {
		delete(active, root)
	}
	for _, r := range removes {
		subject := [32]byte(r.p.SubjectSigningKey)
		if removed[subject] {
			continue
		}
		candidate := maps.Clone(removed)
		candidate[subject] = true
		nextActive := make(map[[32]byte]bool)
		g.close(root, nextActive, candidate, g.pinned)
		if g.retire != nil {
			delete(nextActive, root)
		}
		if len(nextActive) == 0 {
			continue
		}
		removed = candidate
		active = nextActive
	}
	g.removed = removed
	g.active = active
	return g
}

func pinnedSet(r *record) map[[32]byte]bool {
	pinned := make(map[[32]byte]bool, len(r.p.AcceptedOwnerAdds))
	for _, b := range r.p.AcceptedOwnerAdds {
		pinned[[32]byte(b)] = true
	}
	return pinned
}

func (g ownership) close(root [32]byte, set, excluded map[[32]byte]bool, pinned map[[32]byte]bool) {
	queue := make([][32]byte, 1, MaxOwners)
	queue[0] = root
	set[root] = true
	for i := 0; i < len(queue); i++ {
		signer := queue[i]
		for _, r := range g.adds[signer] {
			subject := [32]byte(r.p.SubjectSigningKey)
			if signer == root && pinned != nil && !pinned[r.id] {
				continue
			}
			if set[subject] || excluded[subject] {
				continue
			}
			set[subject] = true
			queue = append(queue, subject)
		}
	}
}
