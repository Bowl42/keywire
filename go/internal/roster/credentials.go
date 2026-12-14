package roster

import (
	"bytes"
	"time"
)

func (s *State) Credentials(noiseKey [32]byte, now time.Time) [][]byte {
	if _, _, ok := s.Admit(noiseKey, now); !ok {
		return nil
	}
	a := s.admitted[noiseKey]
	depth, parents := s.parents()
	records := make([][]byte, 0, MaxOwnerDepth+2)
	records = append(records, bytes.Clone(a.record.envelope))
	signer := a.record.signer
	if a.role == RoleOwner && signer == [32]byte(a.record.p.SubjectSigningKey) {
		return records
	}
	d, ok := depth[signer]
	if !ok || d > MaxOwnerDepth || a.role == RoleOwner && d+1 > MaxOwnerDepth {
		return nil
	}
	for {
		r := parents[signer]
		if r == nil || len(records) == MaxCredentials {
			return nil
		}
		records = append(records, bytes.Clone(r.envelope))
		if signer == s.graph.genesis.signer {
			return records
		}
		signer = r.signer
	}
}

// parents chooses shortest chains first, then the highest grant at each
// depth; once the genesis owner is retired, its only grants are those pinned.
func (s *State) parents() (map[[32]byte]int, map[[32]byte]*record) {
	depth := make(map[[32]byte]int)
	parents := make(map[[32]byte]*record)
	if s.graph.genesis == nil {
		return depth, parents
	}
	root := s.graph.genesis.signer
	depth[root] = 0
	parents[root] = s.graph.genesis
	queue := [][32]byte{root}
	for i := 0; i < len(queue); i++ {
		signer := queue[i]
		for _, r := range s.graph.adds[signer] {
			subject := [32]byte(r.p.SubjectSigningKey)
			if !s.graph.active[subject] || subject == root || signer == root && s.graph.retired && !s.graph.pinned[r.id] {
				continue
			}
			d := depth[signer] + 1
			old, seen := depth[subject]
			if !seen {
				depth[subject] = d
				parents[subject] = r
				queue = append(queue, subject)
			} else if old == d && higher(r, parents[subject], false) {
				parents[subject] = r
			}
		}
	}
	return depth, parents
}

// NameCredentials are the Network's name record and the chain that makes
// its signer an owner, from which a roster of them alone tells the name;
// nil without a name.
func (s *State) NameCredentials() [][]byte {
	r := s.networkRecord()
	if r == nil {
		return nil
	}
	depth, parents := s.parents()
	if d, ok := depth[r.signer]; !ok || d > MaxOwnerDepth {
		return nil
	}
	records := [][]byte{bytes.Clone(r.envelope)}
	for signer := r.signer; ; {
		p := parents[signer]
		if p == nil || len(records) == MaxCredentials {
			return nil
		}
		records = append(records, bytes.Clone(p.envelope))
		if signer == s.graph.genesis.signer {
			return records
		}
		signer = p.signer
	}
}
