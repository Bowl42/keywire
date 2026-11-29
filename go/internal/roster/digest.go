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
	var records [][]byte
	for _, r := range s.records {
		if r.signer == signer {
			records = append(records, bytes.Clone(r.envelope))
		}
	}
	return records
}

func (s *State) Digests() []SignerDigest {
	bySigner := make(map[[32]byte][]*record)
	for _, r := range s.records {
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
