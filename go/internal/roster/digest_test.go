package roster

import (
	"bytes"
	"crypto/sha256"
	"slices"
	"testing"
)

func TestSignerDigests(t *testing.T) {
	s, a, network, genesis := newGenesis(t)
	b, phone := device("node-b"), device("phone-1")
	add := signed(t, a, network, payload(addKind, 5, b))
	node := signed(t, b, network, payload(nodeKind, 10, b))
	member := signed(t, b, network, payload(memberKind, 20, phone))
	applyOK(t, s, testNow, member, node, add)
	digest := func(envs ...[]byte) [32]byte {
		ids := make([][32]byte, 0, len(envs))
		for _, env := range envs {
			ids = append(ids, sha256.Sum256(env))
		}
		slices.SortFunc(ids, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
		var concatenated []byte
		for _, id := range ids {
			concatenated = append(concatenated, id[:]...)
		}
		return sha256.Sum256(concatenated)
	}
	expected := []SignerDigest{{a.pub, testSeq(5), digest(genesis, add)}, {b.pub, testSeq(20), digest(node, member)}}
	slices.SortFunc(expected, func(a, b SignerDigest) int { return bytes.Compare(a.Signer[:], b.Signer[:]) })
	equalVector(t, s.Digests(), expected)
	superseding := signed(t, b, network, payload(memberKind, 21, phone))
	applyOK(t, s, testNow, superseding)
	for _, d := range s.Digests() {
		if d.Signer == b.pub && (d.MaxSeq != testSeq(21) || d.Digest != digest(node, superseding)) {
			t.Fatal("digest includes superseded record")
		}
	}
}
