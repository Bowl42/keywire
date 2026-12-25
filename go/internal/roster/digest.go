package roster

import (
	"bytes"
	"crypto/sha256"
	"hash"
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

// ServiceBuckets is how many digests the records services sign have.
const ServiceBuckets = 64

// bucket is the service bucket of r, or false for a record of an
// ever-owner, which Digests covers.
func (s *State) bucket(r *record) (int, bool) {
	return int(r.signer[0]) % ServiceBuckets, !s.graph.ever[r.signer]
}

// ServiceDigests are the digests of the records services sign, by bucket:
// SHA-256 of the ascending record ids, or zero for none. Those records are
// one for each service, too many to list by signer.
func (s *State) ServiceDigests() [ServiceBuckets][32]byte {
	var digests [ServiceBuckets][32]byte
	var hashes [ServiceBuckets]hash.Hash
	for _, r := range s.records {
		i, ok := s.bucket(r)
		if !ok {
			continue
		}
		if hashes[i] == nil {
			hashes[i] = sha256.New()
		}
		_, _ = hashes[i].Write(r.id[:])
	}
	for i, h := range hashes {
		if h != nil {
			h.Sum(digests[i][:0])
		}
	}
	return digests
}

// ServiceRecords are the records of the buckets that differ from digests.
func (s *State) ServiceRecords(digests [ServiceBuckets][32]byte) [][]byte {
	own := s.ServiceDigests()
	var records [][]byte
	for _, r := range s.records {
		if i, ok := s.bucket(r); ok && own[i] != digests[i] {
			records = append(records, bytes.Clone(r.envelope))
		}
	}
	return records
}

// SignerSeq is the highest seq signer signed a held record with, 0 for none.
func (s *State) SignerSeq(signer [32]byte) uint64 {
	var seq uint64
	for _, r := range s.records {
		if r.signer == signer {
			seq = max(seq, r.p.Seq)
		}
	}
	return seq
}

// Digests are the digests of the records of each ever-owner.
func (s *State) Digests() []SignerDigest {
	bySigner := make(map[[32]byte][]*record)
	for _, r := range s.records {
		if _, service := s.bucket(r); service {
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
