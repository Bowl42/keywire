package keywire

import (
	"time"

	"github.com/openvandra/keywire/go/internal/roster"
)

// provenName verifies records as a proof of the guest Network's name
// beside the credentials the guest connected with: a fresh roster of that
// Network must accept them all and name it.
func provenName(p *GuestPeer, records [][]byte, now time.Time, ds ...Domain) (string, bool) {
	if p.Anonymous || len(p.credentials) == 0 || !validNameRecords(Grantee{}, records) {
		return "", false
	}
	state := roster.New([32]byte(p.Network), ds...)
	all := make([][]byte, 0, len(p.credentials)+len(records))
	result, err := state.Apply(append(append(all, p.credentials...), records...), now)
	if err != nil {
		return "", false
	}
	for _, r := range result.Results {
		if !r.Accepted {
			return "", false
		}
	}
	return state.NetworkName()
}

// validNameRecords says whether a guest may send records as a name proof.
func validNameRecords(g Grantee, records [][]byte) bool {
	if len(records) == 0 {
		return true
	}
	if g.Anonymous || len(records) > MaxNameRecords {
		return false
	}
	for _, r := range records {
		if len(r) < roster.MinEnvelopeSize || len(r) > roster.MaxEnvelopeSize {
			return false
		}
	}
	return true
}
