package roster

import (
	"bytes"
	"crypto/sha256"

	"github.com/Bowl42/keywire/go/internal/domain"
	"github.com/Bowl42/keywire/go/internal/wirepb"
)

const maxSigningDomain = domain.MaxLength + len(" roster v1\x00")

func NetworkID(genesisPub [32]byte, ds ...domain.Domain) [32]byte {
	var b [domain.MaxLength + len(" network v1\x00") + 32]byte
	n := copy(b[:], domain.Choose(ds).String()+" network v1\x00")
	n += copy(b[n:], genesisPub[:])
	return sha256.Sum256(b[:n])
}

type record struct {
	id       [32]byte
	signer   [32]byte
	envelope []byte
	p        *wirepb.RecordPayload
}

func parse(envelope []byte, network [32]byte, ds ...domain.Domain) (*record, error) {
	if len(envelope) < MinEnvelopeSize || len(envelope) > MaxEnvelopeSize {
		return nil, fail(CodeSize)
	}
	ver := envelope[0]
	if ver != Version && ver != Version2 {
		return nil, fail(CodeVersion)
	}
	signer := [32]byte(envelope[1:33])
	if !validSigningKey(signer) {
		return nil, fail(CodeSignerKey)
	}
	if !verify(ver, signer, envelope[33:97], network, envelope[97:], ds...) {
		return nil, fail(CodeSignature)
	}
	envelope = bytes.Clone(envelope)
	p, err := scan(envelope[97:], ver)
	if err != nil {
		return nil, err
	}
	return &record{id: sha256.Sum256(envelope), signer: signer, envelope: envelope, p: p}, nil
}

func signedMessage(ver byte, network [32]byte, payload, buf []byte, ds ...domain.Domain) []byte {
	n := copy(buf, domain.Choose(ds).String()+" roster v1\x00")
	buf[n] = ver
	n++
	n += copy(buf[n:], network[:])
	n += copy(buf[n:], payload)
	return buf[:n]
}
