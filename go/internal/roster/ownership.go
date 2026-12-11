package roster

import "github.com/Bowl42/keywire/go/internal/wirepb"

type ownership struct {
	genesis *record
	ever    map[[32]byte]bool
	removed map[[32]byte]bool
	active  map[[32]byte]bool
	adds    map[[32]byte][]*record
}

func discover(records []*record) ownership {
	g := ownership{ever: make(map[[32]byte]bool), removed: make(map[[32]byte]bool), active: make(map[[32]byte]bool), adds: make(map[[32]byte][]*record)}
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
	g.close(root, g.ever, nil)
	for _, r := range records {
		if r.p.Kind == wirepb.RecordKind_RECORD_KIND_OWNER_REMOVE && g.ever[r.signer] {
			g.removed[[32]byte(r.p.SubjectSigningKey)] = true
		}
	}
	g.close(root, g.active, g.removed)
	if g.removed[root] {
		delete(g.active, root)
	}
	return g
}

func (g ownership) close(root [32]byte, set, excluded map[[32]byte]bool) {
	queue := make([][32]byte, 1, MaxOwners)
	queue[0] = root
	set[root] = true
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
