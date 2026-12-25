package roster

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"time"

	"github.com/openvandra/keywire/go/internal/domain"
)

// Statement bounds (spec/roster.md, Statements).
const (
	StatementVersion    = 1
	StatementHeaderSize = 97
	MaxPurpose          = 64
	MaxStatementData    = 1024
	MinStatementSize    = StatementHeaderSize + 1 + 1
	MaxStatementSize    = StatementHeaderSize + 1 + MaxPurpose + MaxStatementData
	MaxSignerProof      = MaxCredentials
)

const maxStatementDomain = domain.MaxLength + len(" statement v1\x00")

// Statement is a signed statement: a purpose label and data, signed by
// Signer for one Network.
type Statement struct {
	Signer    [32]byte
	Purpose   string
	Data      []byte
	Signature [64]byte
}

// Signatory is who a statement's key stands for in a roster.
type Signatory struct {
	Role  Role
	Noise [32]byte
	Name  string
	// Node is an owner's or service's NodeID, zero for a member.
	Node [NodeIDSize]byte
	// App is the application a member's or service's record names, if any.
	App string
}

// ValidPurpose reports whether p is 1 to MaxPurpose bytes of a-z, 0-9,
// '.', '-' and '_'.
func ValidPurpose(p string) bool { return validLabel(p, MaxPurpose) }

// ValidApp reports whether app is 1 to MaxApp bytes of a-z, 0-9, '.', '-'
// and '_'.
func ValidApp(app string) bool { return validLabel(app, MaxApp) }

func validLabel(s string, most int) bool {
	if len(s) == 0 || len(s) > most {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !labelByte(s[i]) {
			return false
		}
	}
	return true
}

func labelByte(c byte) bool {
	return 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '.' || c == '-' || c == '_'
}

func statementMessage(network [32]byte, purpose string, data []byte, ds ...domain.Domain) []byte {
	buf := make([]byte, 0, maxStatementDomain+1+32+1+len(purpose)+len(data))
	buf = append(buf, domain.Choose(ds).String()+" statement v1\x00"...)
	buf = append(buf, StatementVersion)
	buf = append(buf, network[:]...)
	buf = append(buf, byte(len(purpose)))
	buf = append(buf, purpose...)
	return append(buf, data...)
}

// SignStatement signs purpose and data for network with priv.
func SignStatement(priv ed25519.PrivateKey, network [32]byte, purpose string, data []byte, ds ...domain.Domain) (Statement, error) {
	if !ValidPurpose(purpose) {
		return Statement{}, fail(CodePurpose)
	}
	if len(data) > MaxStatementData {
		return Statement{}, fail(CodeData)
	}
	sig, err := SignBytes(priv, statementMessage(network, purpose, data, ds...))
	if err != nil {
		return Statement{}, err
	}
	return Statement{Signer: [32]byte(priv[32:]), Purpose: purpose, Data: bytes.Clone(data), Signature: [64]byte(sig)}, nil
}

// Bytes encodes st: version | signer | signature | purpose_len | purpose |
// data. A statement whose purpose or data is out of its bounds, as one
// built or changed by hand, fails before anything is allocated.
func (st Statement) Bytes() ([]byte, error) {
	if !ValidPurpose(st.Purpose) {
		return nil, fail(CodePurpose)
	}
	if len(st.Data) > MaxStatementData {
		return nil, fail(CodeData)
	}
	b := make([]byte, 0, StatementHeaderSize+1+len(st.Purpose)+len(st.Data))
	b = append(b, StatementVersion)
	b = append(b, st.Signer[:]...)
	b = append(b, st.Signature[:]...)
	b = append(b, byte(len(st.Purpose)))
	b = append(b, st.Purpose...)
	return append(b, st.Data...), nil
}

// ID is SHA-256 of the statement's bytes; it fails as Bytes does.
func (st Statement) ID() ([32]byte, error) {
	b, err := st.Bytes()
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

// ParseStatement reads a statement, checking its size, version, purpose
// and data; it verifies nothing.
func ParseStatement(b []byte) (Statement, error) {
	if len(b) < MinStatementSize || len(b) > MaxStatementSize {
		return Statement{}, fail(CodeSize)
	}
	if b[0] != StatementVersion {
		return Statement{}, fail(CodeVersion)
	}
	n := int(b[StatementHeaderSize])
	rest := b[StatementHeaderSize+1:]
	if n == 0 || n > MaxPurpose || n > len(rest) || !ValidPurpose(string(rest[:n])) {
		return Statement{}, fail(CodePurpose)
	}
	if len(rest)-n > MaxStatementData {
		return Statement{}, fail(CodeData)
	}
	return Statement{Signer: [32]byte(b[1:33]), Signature: [64]byte(b[33:97]), Purpose: string(rest[:n]), Data: bytes.Clone(rest[n:])}, nil
}

// CheckStatement checks st's purpose (its form, then that it is the one
// expected), data, signer key and signature for network.
func CheckStatement(st Statement, network [32]byte, purpose string, ds ...domain.Domain) error {
	if !ValidPurpose(st.Purpose) || st.Purpose != purpose {
		return fail(CodePurpose)
	}
	if len(st.Data) > MaxStatementData {
		return fail(CodeData)
	}
	if !validSigningKey(st.Signer) {
		return fail(CodeSignerKey)
	}
	if !VerifyBytes(st.Signer, st.Signature[:], statementMessage(network, st.Purpose, st.Data, ds...)) {
		return fail(CodeSignature)
	}
	return nil
}

// StatementSigner is who signing stands for as a statement signer at now:
// an admitted owner with that signing key, or the one admitted member or
// service, unexpired with no grace, whose highest record names it. A key of
// two of those, or of one and any ever-owner, is in conflict.
func (s *State) StatementSigner(signing [32]byte, now time.Time) (Signatory, error) {
	others := 0
	var other, owner Signatory
	var otherExpires uint64
	ownerFound := false
	for noise, a := range s.admitted {
		if len(a.record.p.SubjectSigningKey) != 32 || [32]byte(a.record.p.SubjectSigningKey) != signing {
			continue
		}
		switch a.role {
		case RoleMember, RoleService:
			if !fresh(a.expires, now, MemberGrace) {
				continue
			}
			others++
			other, otherExpires = Signatory{Role: a.role, Noise: noise, Name: a.name, App: a.record.p.App}, a.expires
			if a.role == RoleService {
				other.Node = [NodeIDSize]byte(a.record.p.NodeId)
			}
		case RoleOwner:
			ownerFound = true
			owner = Signatory{Role: RoleOwner, Noise: noise, Name: a.name, Node: [NodeIDSize]byte(a.record.p.NodeId)}
		}
	}
	if others > 1 || others == 1 && s.graph.ever[signing] {
		return Signatory{}, fail(CodeConflict)
	}
	if ownerFound {
		return owner, nil
	}
	if others == 1 && fresh(otherExpires, now, 0) {
		return other, nil
	}
	return Signatory{}, fail(CodeNotSigner)
}

// SignerProof is the credentials of the device signing stands for: at most
// MaxSignerProof records, nil if it stands for none.
func (s *State) SignerProof(signing [32]byte, now time.Time) [][]byte {
	who, err := s.StatementSigner(signing, now)
	if err != nil {
		return nil
	}
	records := s.Credentials(who.Noise, now)
	if len(records) > MaxSignerProof {
		return nil
	}
	return records
}

// VerifyStatementProof verifies st for purpose against a fresh roster of
// network built from proof alone, at the verifier's now.
func VerifyStatementProof(network [32]byte, st Statement, purpose string, proof [][]byte, now time.Time, ds ...domain.Domain) (Signatory, error) {
	if err := CheckStatement(st, network, purpose, ds...); err != nil {
		return Signatory{}, err
	}
	if len(proof) == 0 || len(proof) > MaxSignerProof {
		return Signatory{}, fail(CodeProof)
	}
	for _, env := range proof {
		if len(env) < MinEnvelopeSize || len(env) > MaxEnvelopeSize {
			return Signatory{}, fail(CodeProof)
		}
	}
	s := New(network, ds...)
	result, err := s.Apply(proof, now)
	if err != nil {
		return Signatory{}, fail(CodeProof)
	}
	for _, in := range result.Results {
		if !in.Accepted {
			return Signatory{}, fail(CodeProof)
		}
	}
	return s.StatementSigner(st.Signer, now)
}
