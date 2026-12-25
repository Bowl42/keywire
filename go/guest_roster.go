package keywire

import (
	"time"

	"github.com/openvandra/keywire/go/internal/roster"
)

func freshRoster(network NetworkID, records [][]byte, now time.Time, ds ...Domain) (*roster.State, error) {
	return mergeCredentials(roster.New([32]byte(network), ds...), records, now)
}

// mergeCredentials merges a guest's credentials, 1 to 16 records of at most
// 1536 bytes each, into state, every one accepted.
func mergeCredentials(state *roster.State, records [][]byte, now time.Time) (*roster.State, error) {
	if len(records) == 0 || len(records) > roster.MaxCredentials {
		return nil, errHandshake
	}
	for _, record := range records {
		if len(record) > roster.MaxEnvelopeSize {
			return nil, errHandshake
		}
	}
	result, err := state.Apply(records, now)
	if err != nil {
		return nil, errHandshake
	}
	for _, result := range result.Results {
		if !result.Accepted {
			return nil, errHandshake
		}
	}
	return state, nil
}

// unexpiredMember returns the expiry of key's member record if state admits
// it as a member unexpired at now, with no grace.
func unexpiredMember(state *roster.State, key Key, now time.Time) (uint64, bool) {
	role, _, ok := state.Admit([32]byte(key), now)
	if !ok || role != roster.RoleMember {
		return 0, false
	}
	for _, member := range state.Members(now) {
		if member.NoiseKey == [32]byte(key) && member.ExpiresMs > uint64(max(0, now.UnixMilli())) {
			return member.ExpiresMs, true
		}
	}
	return 0, false
}
