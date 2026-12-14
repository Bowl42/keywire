package keywire

import (
	"bytes"

	"github.com/Bowl42/keywire/go/internal/roster"
	"github.com/Bowl42/keywire/go/internal/wirepb"
)

func (r *Roster) summary(v2 bool) *wirepb.RosterSummary {
	r.mu.Lock()
	defer r.mu.Unlock()
	digests := r.state.DigestsV1()
	if v2 {
		digests = r.state.Digests()
	}
	summary := &wirepb.RosterSummary{}
	for _, d := range digests {
		summary.Signers = append(summary.Signers, &wirepb.SignerDigest{
			Signer: d.Signer[:], MaxSeq: d.MaxSeq, Digest: d.Digest[:],
		})
	}
	return summary
}

func (r *Roster) differingRecords(remote *wirepb.RosterSummary, v2 bool) [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	var digests []roster.SignerDigest
	if v2 {
		digests = r.state.Digests()
	} else {
		digests = r.state.DigestsV1()
	}
	var records [][]byte
	for _, d := range digests {
		equal := false
		for _, other := range remote.Signers {
			if bytes.Equal(d.Signer[:], other.Signer) && d.MaxSeq == other.MaxSeq && bytes.Equal(d.Digest[:], other.Digest) {
				equal = true
				break
			}
		}
		if !equal {
			if v2 {
				records = append(records, r.state.SignerRecords(d.Signer)...)
			} else {
				records = append(records, r.state.SignerRecordsV1(d.Signer)...)
			}
		}
	}
	return records
}
