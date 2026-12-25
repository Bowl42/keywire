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

func (s *State) NetworkName() (string, bool) {
	if r := s.networkRecord(); r != nil {
		return r.p.Name, true
	}
	return "", false
}
