package roster

import (
	"bytes"

	"github.com/openvandra/keywire/go/internal/wirepb"
)

type ownership struct {
	genesis *record
	ever    map[[32]byte]bool
	removed map[[32]byte]bool
	active  map[[32]byte]bool
	adds    map[[32]byte][]*record
	// retired means an owner other than the genesis signed a
	// genesis-retire: the genesis signer is removed and only the
	// owner-adds in pinned count of those it signed.
	retired bool
	// roots are the subjects of pinned, from which active is the closure
	// once retired.
	roots [][32]byte
	// pinned holds the ids of the genesis-signed owner-adds that count
	// once retired.
	pinned map[[32]byte]bool
}

// discover computes ownership over any set of records, retained or not:
// each step reads only what retention keeps whole (every owner-add key's
// highest, every owner-remove subject, and of genesis-retires whether a
// signer has none, one or more than one), so a merge and the state it
// leaves agree.
func discover(records []*record) ownership {
	g := ownership{ever: make(map[[32]byte]bool), removed: make(map[[32]byte]bool), active: make(map[[32]byte]bool), adds: make(map[[32]byte][]*record), pinned: make(map[[32]byte]bool)}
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
	g.close([][32]byte{root}, g.ever, nil)
	for _, r := range records {
		if r.p.Kind == wirepb.RecordKind_RECORD_KIND_OWNER_REMOVE && g.ever[r.signer] {
			g.removed[[32]byte(r.p.SubjectSigningKey)] = true
		}
	}
	retires := g.retires(records, root)
	if len(retires) == 0 {
		g.close([][32]byte{root}, g.active, g.removed)
		return g
	}
	g.retired = true
	g.removed[root] = true
	// The highest genesis-signed owner-add of each subject is the one a
	// pin must name; a higher one, as a stolen genesis key can sign,
	// leaves the subject without a root rather than in its place.
	top := make(map[[32]byte]*record)
	for _, r := range g.adds[root] {
		subject := [32]byte(r.p.SubjectSigningKey)
		if subject != root && higher(r, top[subject], false) {
			top[subject] = r
		}
	}
	for subject, r := range top {
		if pinnedByAll(r.id, retires) {
			g.pinned[r.id] = true
			g.roots = append(g.roots, subject)
		}
	}
	g.close(g.roots, g.active, g.removed)
	return g
}

// retires are the pins each signer of a genesis-retire holds to: the
// pins of its one genesis-retire, or none (nil) for a signer that signed
// two or more, which cannot be told apart.
func (g ownership) retires(records []*record, root [32]byte) map[[32]byte][][]byte {
	var out map[[32]byte][][]byte
	var first map[[32]byte][32]byte
	for _, r := range records {
		if r.p.Kind != wirepb.RecordKind_RECORD_KIND_GENESIS_RETIRE || !g.ever[r.signer] || r.signer == root || [32]byte(r.p.SubjectSigningKey) != root {
			continue
		}
		if out == nil {
			out = make(map[[32]byte][][]byte)
			first = make(map[[32]byte][32]byte)
		}
		id, seen := first[r.signer]
		switch {
		case !seen:
			first[r.signer] = r.id
			out[r.signer] = r.p.PinnedOwnerAdds
		case id != r.id:
			out[r.signer] = nil
		}
	}
	return out
}

func pinnedByAll(id [32]byte, retires map[[32]byte][][]byte) bool {
	for _, pins := range retires {
		found := false
		for _, pin := range pins {
			if bytes.Equal(pin, id[:]) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// counts reports whether owner-add r counts toward owners: signed by an
// active owner, or a genesis-signed one a retirement pinned.
func (g ownership) counts(r *record) bool {
	return g.active[r.signer] || g.pinned[r.id]
}

// close adds to set the roots not excluded and every key reachable from
// them over owner-adds, entering no excluded key. Before retirement the
// one root is the genesis signer, which no owner-remove can name.
func (g ownership) close(roots [][32]byte, set, excluded map[[32]byte]bool) {
	queue := make([][32]byte, 0, MaxOwners)
	for _, root := range roots {
		if set[root] || excluded[root] {
			continue
		}
		set[root] = true
		queue = append(queue, root)
	}
	for i := 0; i < len(queue); i++ {
		for _, r := range g.adds[queue[i]] {
			subject := [32]byte(r.p.SubjectSigningKey)
			if set[subject] || excluded[subject] {
				continue
			}
			set[subject] = true
			queue = append(queue, subject)
		}
	}
}
