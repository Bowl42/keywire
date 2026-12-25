package roster

import (
	"bytes"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/openvandra/keywire/go/internal/urls"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

// readVarint distinguishes truncated fields from non-canonical integers.
func readVarint(b []byte) (uint64, int, error) {
	var v uint64
	for i := 0; i < 10; i++ {
		if i == len(b) {
			return 0, 0, fail(CodeTrailing)
		}
		c := b[i]
		if i == 9 && c > 1 {
			return 0, 0, fail(CodeVarint)
		}
		v |= uint64(c&0x7f) << (7 * i)
		if c < 0x80 {
			if i > 0 && c == 0 {
				return 0, 0, fail(CodeVarint)
			}
			return v, i + 1, nil
		}
	}
	return 0, 0, fail(CodeVarint)
}

// lastField is the payload's highest field number.
const lastField = 14

func scan(b []byte) (*wirepb.RecordPayload, error) {
	p := new(wirepb.RecordPayload)
	var seen uint16
	previous := uint64(0)
	for len(b) > 0 {
		tag, n, err := readVarint(b)
		if err != nil {
			return nil, err
		}
		b = b[n:]
		field, wire := tag>>3, tag&7
		if field < 1 || field > lastField {
			return nil, fail(CodeFieldUnknown)
		}
		want := uint64(2)
		if field == 1 || field == 2 || field == 5 || field == 11 {
			want = 0
		}
		if wire != want {
			return nil, fail(CodeWireType)
		}
		if field == previous && field != 7 && field != 9 && field != 12 && field != 14 {
			return nil, fail(CodeFieldDuplicate)
		}
		if field < previous {
			return nil, fail(CodeFieldOrder)
		}
		previous = field
		seen |= 1 << field
		v, n, err := readVarint(b)
		if err != nil {
			return nil, err
		}
		b = b[n:]
		if want == 0 {
			if v == 0 {
				return nil, fail(CodeDefaultEncoded)
			}
			switch field {
			case 1:
				if v > uint64(wirepb.RecordKind_RECORD_KIND_SERVICE) {
					return nil, fail(CodeKind)
				}
				p.Kind = wirepb.RecordKind(v)
			case 11:
				if v != 1 {
					return nil, fail(CodeRange)
				}
				p.Temporary = true
			case 2, 5:
				if v > MaxInteger {
					return nil, fail(CodeRange)
				}
				if field == 2 {
					p.Seq = v
				} else {
					p.ExpiresMs = v
				}
			}
			continue
		}
		if v > uint64(len(b)) {
			return nil, fail(CodeTrailing)
		}
		value := b[:int(v)]
		b = b[int(v):]
		if v == 0 && field != 7 && field != 9 {
			return nil, fail(CodeDefaultEncoded)
		}
		switch field {
		case 3, 4:
			if len(value) != 32 {
				return nil, fail(CodeKey)
			}
			if field == 3 {
				p.SubjectNoiseKey = value
			} else {
				p.SubjectSigningKey = value
			}
		case 6:
			if !validName(value) {
				return nil, fail(CodeName)
			}
			p.Name = string(value)
		case 7:
			if len(p.Endpoints) == MaxEndpoints || !validEndpoint(value) || slices.Contains(p.Endpoints, string(value)) {
				return nil, fail(CodeEndpoint)
			}
			p.Endpoints = append(p.Endpoints, string(value))
		case 9:
			if len(p.Relays) == MaxRelays || !validEndpoint(value) || slices.Contains(p.Relays, string(value)) {
				return nil, fail(CodeEndpoint)
			}
			p.Relays = append(p.Relays, string(value))
		case 10:
			if len(value) > MaxMeta {
				return nil, fail(CodeMeta)
			}
			p.Meta = value
		case 12:
			if len(value) != 32 {
				return nil, fail(CodeKey)
			}
			n := len(p.PinnedOwnerAdds)
			if n == MaxPins || n > 0 && bytes.Compare(value, p.PinnedOwnerAdds[n-1]) <= 0 {
				return nil, fail(CodePin)
			}
			p.PinnedOwnerAdds = append(p.PinnedOwnerAdds, value)
		case 8:
			if len(value) != NodeIDSize || [NodeIDSize]byte(value) == [NodeIDSize]byte{} {
				return nil, fail(CodeNodeID)
			}
			p.NodeId = value
		case 13:
			if !ValidApp(string(value)) {
				return nil, fail(CodeApp)
			}
			p.App = string(value)
		case 14:
			if len(value) != RelayIDSize || len(p.RelayIds) == MaxRelays {
				return nil, fail(CodeRelayID)
			}
			p.RelayIds = append(p.RelayIds, value)
		}
	}
	required, allowed := presence(p.Kind)
	for field := uint8(1); field <= lastField; field++ {
		if required&(1<<field) != 0 && seen&(1<<field) == 0 {
			return nil, fail(CodeFieldMissing)
		}
	}
	for field := uint8(1); field <= lastField; field++ {
		if seen&(1<<field) != 0 && allowed&(1<<field) == 0 {
			return nil, fail(CodeFieldForbidden)
		}
	}
	if len(p.SubjectNoiseKey) != 0 && [32]byte(p.SubjectNoiseKey) == [32]byte{} {
		return nil, fail(CodeKey)
	}
	if len(p.SubjectSigningKey) != 0 && !validSigningKey([32]byte(p.SubjectSigningKey)) {
		return nil, fail(CodeKey)
	}
	if life := lifetime(p.Kind); life != 0 && p.ExpiresMs > p.Seq+uint64(life.Milliseconds()) {
		return nil, fail(CodeRange)
	}
	if len(p.RelayIds) != 0 && len(p.RelayIds) != len(p.Relays) {
		return nil, fail(CodeRelayID)
	}
	return p, nil
}

// lifetime is how long a record of kind may admit its key, zero for a kind
// that does not expire.
func lifetime(kind wirepb.RecordKind) time.Duration {
	switch kind {
	case wirepb.RecordKind_RECORD_KIND_MEMBER:
		return MaxMemberLifetime
	case wirepb.RecordKind_RECORD_KIND_SERVICE:
		return MaxServiceLifetime
	}
	return 0
}

func presence(kind wirepb.RecordKind) (required, allowed uint16) {
	const common = 1<<1 | 1<<2
	switch kind {
	case wirepb.RecordKind_RECORD_KIND_MEMBER:
		required = common | 1<<3 | 1<<5 | 1<<6
		return required, required | 1<<4 | 1<<10 | 1<<11 | 1<<13
	case wirepb.RecordKind_RECORD_KIND_SERVICE:
		required = common | 1<<3 | 1<<4 | 1<<5 | 1<<6 | 1<<8 | 1<<13
		return required, required | 1<<10
	case wirepb.RecordKind_RECORD_KIND_REVOKE:
		required = common | 1<<3
	case wirepb.RecordKind_RECORD_KIND_OWNER_ADD:
		required = common | 1<<3 | 1<<4 | 1<<6 | 1<<8
	case wirepb.RecordKind_RECORD_KIND_OWNER_REMOVE:
		required = common | 1<<4
	case wirepb.RecordKind_RECORD_KIND_NODE:
		return common | 1<<6, common | 1<<6 | 1<<7 | 1<<9 | 1<<10 | 1<<14
	case wirepb.RecordKind_RECORD_KIND_NETWORK:
		required = common | 1<<6
	case wirepb.RecordKind_RECORD_KIND_GENESIS_RETIRE:
		required = common | 1<<4 | 1<<12
	default:
		return 1 << 1, 1 << 1
	}
	return required, required
}

// validName reports whether b is a name a person may be shown: 1 to
// MaxNameSize bytes of UTF-8 with no control, format, line or paragraph
// separator characters, such as bidi overrides, that could make it read as
// another, and no white space at either end.
func validName(b []byte) bool {
	if len(b) == 0 || len(b) > MaxNameSize || !utf8.Valid(b) {
		return false
	}
	name := string(b)
	if strings.TrimSpace(name) != name {
		return false
	}
	for _, r := range name {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}

// validEndpoint reports whether b is a ws or wss URL in the one grammar
// every implementation takes (internal/urls).
func validEndpoint(b []byte) bool {
	return len(b) >= MinEndpointSize && len(b) <= MaxEndpointSize && urls.Endpoint(string(b))
}

func ValidName(name string) bool { return validName([]byte(name)) }
