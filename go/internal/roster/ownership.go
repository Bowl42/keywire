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
	// owner reachable through its own pinned genesis owner-adds, and not
	// unambiguously removed by other ever-owners within that pinned graph.
	// Root-signed OWNER_REMOVE records and unpinned genesis subtrees are
	// excluded so a compromised genesis key cannot invalidate a retirement.
	for _, r := range records {
		if r.p.Kind != wirepb.RecordKind_RECORD_KIND_GENESIS_RETIRE || r.signer == root || !everAll[r.signer] {
			continue
		}
		pinned := pinnedSet(r)
		everR := make(map[[32]byte]bool)
		g.close(root, everR, nil, pinned)
		if !everR[r.signer] {
			continue
		}
		removedR := map[[32]byte]bool{root: true}
		for _, rem := range records {
			if rem.p.Kind == wirepb.RecordKind_RECORD_KIND_OWNER_REMOVE && rem.signer != root && everR[rem.signer] {
				removedR[[32]byte(rem.p.SubjectSigningKey)] = true
			}
		}
		activeR := make(map[[32]byte]bool)
		g.close(root, activeR, removedR, pinned)
		delete(activeR, root)
		if len(activeR) > 0 && !activeR[r.signer] {
			continue
		}
		if g.retire == nil || bytes.Compare(r.id[:], g.retire.id[:]) < 0 {
			g.retire = r
			g.pinned = pinned
		}
	}

	g.close(root, g.ever, nil, g.pinned)

	// Once genesis is retired, OWNER_REMOVE records signed by genesis no longer
	// count (legitimate pre-retirement removals are re-signed by the retiring
	// owner), so a compromised genesis key cannot remove remaining owners.
	var removes []*record
	allRemoved := make(map[[32]byte]bool)
	if g.retire != nil {
		allRemoved[root] = true
	}
	for _, r := range records {
		if r.p.Kind != wirepb.RecordKind_RECORD_KIND_OWNER_REMOVE || !g.ever[r.signer] {
			continue
		}
		if g.retire != nil && r.signer == root {
			continue
		}
		removes = append(removes, r)
		allRemoved[[32]byte(r.p.SubjectSigningKey)] = true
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

	// Applying every removal would leave no active owner (e.g. concurrent mutual
	// removal of the last owners after genesis retirement). Apply removals in
	// deterministic (signer depth from genesis, record id) order — never
	// attacker-controlled seq — skipping removals by already-removed signers or
	// any removal that would empty the active set.
	depths := g.depths(root)
	slices.SortFunc(removes, func(a, b *record) int {
		if c := cmp.Compare(depths[a.signer], depths[b.signer]); c != 0 {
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
		if removed[r.signer] || removed[subject] {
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

func (g ownership) depths(root [32]byte) map[[32]byte]int {
	depth := map[[32]byte]int{root: 0}
	queue := [][32]byte{root}
	for i := 0; i < len(queue); i++ {
		signer := queue[i]
		for _, r := range g.adds[signer] {
			if signer == root && g.pinned != nil && !g.pinned[r.id] {
				continue
			}
			subject := [32]byte(r.p.SubjectSigningKey)
			if _, ok := depth[subject]; !ok {
				depth[subject] = depth[signer] + 1
				queue = append(queue, subject)
			}
		}
	}
	return depth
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
