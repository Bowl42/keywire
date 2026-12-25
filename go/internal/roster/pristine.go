package roster

import "github.com/openvandra/keywire/go/internal/wirepb"

func (s *State) Pristine(signing, noise [32]byte) bool {
	if s.network != NetworkID(signing, s.domain) {
		return false
	}
	for _, r := range s.records {
		if r.signer != signing {
			return false
		}
		switch r.p.Kind {
		case wirepb.RecordKind_RECORD_KIND_OWNER_ADD:
			if [32]byte(r.p.SubjectSigningKey) != signing || [32]byte(r.p.SubjectNoiseKey) != noise {
				return false
			}
		case wirepb.RecordKind_RECORD_KIND_NODE, wirepb.RecordKind_RECORD_KIND_NETWORK:
		default:
			return false
		}
	}
	return true
}
