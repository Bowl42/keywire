package roster

import (
	"bytes"

	"github.com/openvandra/keywire/go/internal/wirepb"
)

func (s *State) networkRecord() *record {
	var best *record
	for _, r := range s.records {
		if r.p.Kind != wirepb.RecordKind_RECORD_KIND_NETWORK || !s.graph.active[r.signer] {
			continue
		}
		if best == nil || r.p.Seq > best.p.Seq || r.p.Seq == best.p.Seq && bytes.Compare(r.signer[:], best.signer[:]) > 0 {
			best = r
		}
	}
	return best
}

// NetworkSeq is the highest seq of the names of the active owners, 0 for
// none: a new name counts only above it. A removed owner's records, some of
// which the roster keeps for good, do not matter, whatever their seqs.
func (s *State) NetworkSeq() uint64 { return s.networkSeq(s.graph.active) }

func (s *State) networkSeq(active map[[32]byte]bool) uint64 {
	var seq uint64
	for _, r := range s.records {
		if r.p.Kind == wirepb.RecordKind_RECORD_KIND_NETWORK && active[r.signer] {
			seq = max(seq, r.p.Seq)
		}
	}
	return seq
}

func (s *State) NetworkName() (string, bool) {
	if r := s.networkRecord(); r != nil {
		return r.p.Name, true
	}
	return "", false
}
