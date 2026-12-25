package guest

import (
	"errors"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/openvandra/keywire/go/internal/domain"
	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/strictpb"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

const MaxEnvelope = 8192
const MaxToken = MaxEnvelope + 16*(roster.MaxEnvelopeSize+8) + 8

var ErrToken = errors.New("keywire: invalid token")

func Message(network [32]byte, payload []byte, ds ...domain.Domain) []byte {
	b := append([]byte(domain.Choose(ds).String()+" token v1\x00"), roster.Version)
	b = append(b, network[:]...)
	return append(b, payload...)
}

// Payload rejects ambiguous encodings before protobuf decoding, keeping the
// signed bytes and their interpretation identical across implementations.
func Payload(b []byte) (*wirepb.TokenPayload, error) {
	var seen [9]bool
	last := protowire.Number(0)
	for rest := b; len(rest) > 0; {
		num, typ, n := protowire.ConsumeTag(rest)
		if n < 0 || num < 1 || num > 8 || num <= last || n != protowire.SizeTag(num) {
			return nil, ErrToken
		}
		last, seen[num] = num, true
		rest = rest[n:]
		if num == 1 || num == 3 || num == 8 {
			v, n := protowire.ConsumeVarint(rest)
			if typ != protowire.VarintType || n < 0 || n != protowire.SizeVarint(v) || v == 0 || v > 1<<63-1 || num == 1 && v > 2 || num == 8 && v != 1 {
				return nil, ErrToken
			}
			rest = rest[n:]
		} else {
			v, n := protowire.ConsumeBytes(rest)
			if typ != protowire.BytesType || n < 0 || len(v) == 0 || n != protowire.SizeBytes(len(v)) {
				return nil, ErrToken
			}
			rest = rest[n:]
		}
	}
	var p wirepb.TokenPayload
	if strictpb.Unmarshal(b, &p) != nil || len(p.NodeId) != 16 || len(p.ShareId) != 16 || len(p.Grant) == 0 || len(p.Grant) > 4096 {
		return nil, ErrToken
	}
	switch p.Kind {
	case wirepb.TokenKind_TOKEN_KIND_INVITE:
		if p.ExpiresMs <= 0 || len(p.InviteKey) != 32 || !roster.ValidSigningKey([32]byte(p.InviteKey)) || seen[6] || seen[8] {
			return nil, ErrToken
		}
	case wirepb.TokenKind_TOKEN_KIND_SHARE:
		if seen[4] || len(p.Grantee) != 32 {
			return nil, ErrToken
		}
	default:
		return nil, ErrToken
	}
	return &p, nil
}
