package roster

import (
	"crypto/ed25519"

	"github.com/openvandra/keywire/go/internal/domain"
	"github.com/openvandra/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/proto"
)

func Sign(priv ed25519.PrivateKey, network [32]byte, p *wirepb.RecordPayload, ds ...domain.Domain) ([]byte, error) {
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(p)
	if err != nil {
		return nil, fail(CodeName)
	}
	if len(payload) == 0 || len(payload) > MaxPayloadSize {
		return nil, fail(CodeSize)
	}
	if _, err := scan(payload); err != nil {
		return nil, err
	}
	if len(priv) != ed25519.PrivateKeySize || !validSigningKey([32]byte(priv[32:])) {
		return nil, fail(CodeSignerKey)
	}
	return signPayload(priv, network, payload, ds...), nil
}

func signPayload(priv ed25519.PrivateKey, network [32]byte, payload []byte, ds ...domain.Domain) []byte {
	envelope := make([]byte, EnvelopeHeaderSize+len(payload))
	envelope[0] = Version
	copy(envelope[1:33], priv[32:])
	buf := make([]byte, maxSigningDomain+1+32+len(payload))
	copy(envelope[33:97], ed25519.Sign(priv, signedMessage(network, payload, buf, ds...)))
	copy(envelope[97:], payload)
	return envelope
}

func NextSeq(lastOwnSeq, nowMs uint64) uint64 { return max(lastOwnSeq+1, nowMs) }

// SeqAbove is the seq a signer gives a record that must outrank another's,
// whose seq is other, 0 for none. It is false where that would spend the
// signer's own seqs: past MaxInteger, or more than MaxSeqLead ahead of the
// clock, unless the signer is that far already.
func SeqAbove(lastOwnSeq, other, nowMs uint64) (uint64, bool) {
	seq := NextSeq(lastOwnSeq, nowMs)
	if other >= seq {
		if other >= nowMs+uint64(MaxSeqLead.Milliseconds()) {
			return 0, false
		}
		seq = other + 1
	}
	return seq, seq <= MaxInteger
}
