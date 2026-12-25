package keywire

import (
	"bytes"

	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

// serviceDigestsSize is the size of RosterSummary.service_digests.
const serviceDigestsSize = roster.ServiceBuckets * 32

// summary is what the roster holds, by signer; services adds the digests
// of the records services sign, for a peer that reads them.
func (r *Roster) summary(services bool) *wirepb.RosterSummary {
	r.mu.Lock()
	defer r.mu.Unlock()
	summary := &wirepb.RosterSummary{}
	if digests := r.state.ServiceDigests(); services && digests != ([roster.ServiceBuckets][32]byte{}) {
		summary.ServiceDigests = make([]byte, 0, serviceDigestsSize)
		for _, d := range digests {
			summary.ServiceDigests = append(summary.ServiceDigests, d[:]...)
		}
	}
	for _, d := range r.state.Digests() {
		summary.Signers = append(summary.Signers, &wirepb.SignerDigest{
			Signer: d.Signer[:], MaxSeq: d.MaxSeq, Digest: d.Digest[:],
		})
	}
	return summary
}

// differingRecords are the records whose digests are not in remote, those
// services sign only with services.
func (r *Roster) differingRecords(remote *wirepb.RosterSummary, services bool) [][]byte {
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
	if services {
		var digests [roster.ServiceBuckets][32]byte
		for i := range digests {
			if len(remote.ServiceDigests) == serviceDigestsSize {
				digests[i] = [32]byte(remote.ServiceDigests[i*32:])
			}
		}
		records = append(records, r.state.ServiceRecords(digests)...)
	}
	return records
}
