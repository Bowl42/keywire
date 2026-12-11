package roster

import (
	"crypto/ed25519"

	"github.com/Bowl42/keywire/go/internal/domain"
	"github.com/Bowl42/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/proto"
)

func recordVersion(kind wirepb.RecordKind) byte {
	if kind == wirepb.RecordKind_RECORD_KIND_GENESIS_RETIRE {
		return Version2
	}
	return Version
}

func Sign(priv ed25519.PrivateKey, network [32]byte, p *wirepb.RecordPayload, ds ...domain.Domain) ([]byte, error) {
	ver := recordVersion(p.Kind)
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(p)
	if err != nil {
		return nil, fail(CodeName)
	}
	if len(payload) == 0 || len(payload) > MaxPayloadSize {
		return nil, fail(CodeSize)
	}
	if _, err := scan(payload, ver); err != nil {
		return nil, err
	}
	if len(priv) != ed25519.PrivateKeySize || !validSigningKey([32]byte(priv[32:])) {
		return nil, fail(CodeSignerKey)
	}
	return signPayload(ver, priv, network, payload, ds...), nil
}

func signPayload(ver byte, priv ed25519.PrivateKey, network [32]byte, payload []byte, ds ...domain.Domain) []byte {
	envelope := make([]byte, EnvelopeHeaderSize+len(payload))
	envelope[0] = ver
	copy(envelope[1:33], priv[32:])
	buf := make([]byte, maxSigningDomain+1+32+len(payload))
	copy(envelope[33:97], ed25519.Sign(priv, signedMessage(ver, network, payload, buf, ds...)))
	copy(envelope[97:], payload)
	return envelope
}

func NextSeq(lastOwnSeq, nowMs uint64) uint64 { return max(lastOwnSeq+1, nowMs) }
