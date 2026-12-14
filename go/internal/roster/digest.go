package roster

import (
	"bytes"
	"crypto/sha256"
	"slices"
)

type SignerDigest struct {
	Signer [32]byte
	MaxSeq uint64
	Digest [32]byte
}

func (s *State) SignerRecords(signer [32]byte) [][]byte {
	return s.signerRecords(signer, true)
}

// SignerRecordsV1 returns only v1 envelopes signed by signer, for peers that
// do not advertise v2 roster support.
func (s *State) SignerRecordsV1(signer [32]byte) [][]byte {
	return s.signerRecords(signer, false)
}

func (s *State) signerRecords(signer [32]byte, includeV2 bool) [][]byte {
	var records [][]byte
	for _, r := range s.records {
		if r.signer != signer {
			continue
		}
		if !includeV2 && r.envelope[0] == Version2 {
			continue
		}
		records = append(records, bytes.Clone(r.envelope))
	}
	return records
}

func (s *State) Digests() []SignerDigest {
	return s.digests(true)
}

// DigestsV1 computes per-signer digests over v1 envelopes only, so mixed
// v1/v2 networks converge on v1 records without repeatedly resyncing v2 ones.
func (s *State) DigestsV1() []SignerDigest {
	return s.digests(false)
}

func (s *State) digests(includeV2 bool) []SignerDigest {
	bySigner := make(map[[32]byte][]*record)
	for _, r := range s.records {
		if !includeV2 && r.envelope[0] == Version2 {
			continue
		}
		bySigner[r.signer] = append(bySigner[r.signer], r)
	}
	digests := make([]SignerDigest, 0, len(bySigner))
	for signer, records := range bySigner {
		d := SignerDigest{Signer: signer}
		h := sha256.New()
		for _, r := range records {
			d.MaxSeq = max(d.MaxSeq, r.p.Seq)
			_, _ = h.Write(r.id[:])
		}
		copy(d.Digest[:], h.Sum(nil))
		digests = append(digests, d)
	}
	slices.SortFunc(digests, func(a, b SignerDigest) int { return bytes.Compare(a.Signer[:], b.Signer[:]) })
	return digests
}
