package keywire

import (
	"bytes"

	"github.com/openvandra/keywire/go/internal/wirepb"
)

func (r *Roster) summary() *wirepb.RosterSummary {
	r.mu.Lock()
	defer r.mu.Unlock()
	summary := &wirepb.RosterSummary{}
	for _, d := range r.state.Digests() {
		summary.Signers = append(summary.Signers, &wirepb.SignerDigest{
			Signer: d.Signer[:], MaxSeq: d.MaxSeq, Digest: d.Digest[:],
		})
	}
	return summary
}

func (r *Roster) differingRecords(remote *wirepb.RosterSummary) [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	var records [][]byte
	for _, d := range r.state.Digests() {
		equal := false
		for _, other := range remote.Signers {
			if bytes.Equal(d.Signer[:], other.Signer) && d.MaxSeq == other.MaxSeq && bytes.Equal(d.Digest[:], other.Digest) {
				equal = true
				break
			}
		}
		if !equal {
			records = append(records, r.state.SignerRecords(d.Signer)...)
		}
	}
	return records
}
