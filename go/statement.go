package keywire

import (
	"errors"
	"time"

	"github.com/openvandra/keywire/go/internal/domain"
	"github.com/openvandra/keywire/go/internal/roster"
)

// Statement bounds.
const (
	// MaxPurpose bounds a statement's purpose, in bytes.
	MaxPurpose = roster.MaxPurpose
	// MaxStatementData bounds a statement's data, in bytes.
	MaxStatementData = roster.MaxStatementData
	// MaxStatementSize bounds an encoded statement, in bytes.
	MaxStatementSize = roster.MaxStatementSize
	// MaxSignerProof bounds the records of a signer proof.
	MaxSignerProof = roster.MaxSignerProof
)

// Statement is a short message a device of a Network signs, such as an
// approval of some content: a purpose label of the application's and up to
// MaxStatementData bytes. It verifies while its signer stands in the
// roster it is checked against (Roster.VerifyStatement), or offline from a
// signer proof (VerifyStatementProof).
type Statement struct {
	// Signer is the Ed25519 key that signed it.
	Signer [32]byte
	// Purpose is the application's label for what it says: 1 to
	// MaxPurpose bytes of a-z, 0-9, '.', '-' and '_'.
	Purpose string
	// Data is what it says, at most MaxStatementData bytes.
	Data []byte
	// Signature is Signer's signature.
	Signature [64]byte
}

// StatementError says why a statement did not verify. Code is one of
// "size", "version", "purpose", "data", "signer_key", "signature",
// "proof", "conflict" or "not_signer" (spec/roster.md).
type StatementError struct{ Code string }

func (e *StatementError) Error() string { return "keywire: statement: " + e.Code }

func statementError(err error) error {
	var re *roster.Error
	if errors.As(err, &re) {
		return &StatementError{Code: string(re.Code)}
	}
	return err
}

func (st Statement) internal() roster.Statement {
	return roster.Statement{Signer: st.Signer, Purpose: st.Purpose, Data: st.Data, Signature: st.Signature}
}

func fromInternal(st roster.Statement) Statement {
	return Statement{Signer: st.Signer, Purpose: st.Purpose, Data: st.Data, Signature: st.Signature}
}

// SignStatement signs purpose and data with s for network. It refuses the
// zero Signer, a purpose ValidPurpose refuses and data above
// MaxStatementData bytes, and copies data. Omit ds to use the default
// domain, or pass one Domain.
func SignStatement(s Signer, network NetworkID, purpose string, data []byte, ds ...Domain) (Statement, error) {
	if len(s.private) == 0 {
		return Statement{}, errors.New("keywire: no signing key")
	}
	st, err := roster.SignStatement(s.private, [32]byte(network), purpose, data, domain.Choose(ds))
	if err != nil {
		return Statement{}, statementError(err)
	}
	return fromInternal(st), nil
}

// ValidPurpose reports whether p may be a statement's purpose.
func ValidPurpose(p string) bool { return roster.ValidPurpose(p) }

// ParseStatement reads a statement's bytes, checking their size, version,
// purpose and data. It does not verify the signature.
func ParseStatement(b []byte) (Statement, error) {
	st, err := roster.ParseStatement(b)
	if err != nil {
		return Statement{}, statementError(err)
	}
	return fromInternal(st), nil
}

// Bytes encodes the statement, at most MaxStatementSize bytes. A
// statement whose Purpose or Data is out of its bounds, as one built or
// changed by hand, fails with a *StatementError ("purpose" or "data")
// before anything is allocated.
func (st Statement) Bytes() ([]byte, error) {
	b, err := st.internal().Bytes()
	return b, statementError(err)
}

// ID is the statement's id: SHA-256 of its bytes. It fails as Bytes does.
func (st Statement) ID() ([32]byte, error) {
	id, err := st.internal().ID()
	return id, statementError(err)
}

func signatoryPeer(s roster.Signatory) Peer {
	p := Peer{Key: Key(s.Noise), Role: Role(s.Role), Name: s.Name}
	if s.Role == roster.RoleOwner {
		p.Node = NodeID(s.Node)
	}
	return p
}

// VerifyStatement verifies st as a statement of purpose, and returns the
// device whose signing key signed it: an admitted owner, or an admitted,
// unexpired member (with no grace) whose highest record names the key. A
// statement of any other purpose fails "purpose" before its signature is
// checked. Revoking or expiring the signer fails every statement it
// signed, earlier ones included. The error is a *StatementError.
func (r *Roster) VerifyStatement(st Statement, purpose string) (Peer, error) {
	if err := roster.CheckStatement(st.internal(), [32]byte(r.id), purpose, r.domain); err != nil {
		return Peer{}, statementError(err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	who, err := r.state.StatementSigner(st.Signer, r.now())
	if err != nil {
		return Peer{}, statementError(err)
	}
	return signatoryPeer(who), nil
}

// SignerProof returns the records that let a party outside the Network
// verify statements of the signing key offline (VerifyStatementProof): its
// device's credentials, at most MaxSignerProof; nil if the key stands for
// no device now.
func (r *Roster) SignerProof(signing [32]byte) [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state.SignerProof(signing, r.now())
}

// VerifyStatementProof verifies st as a statement of purpose in the
// Network network of domain d (the zero Domain is the default), from proof
// alone, at the verifier's clock now, which serves expiry only. A proof
// cannot show that no revocation exists: it is as fresh as its source is
// trusted to be. The error is a *StatementError.
func VerifyStatementProof(d Domain, network NetworkID, st Statement, purpose string, proof [][]byte, now time.Time) (Peer, error) {
	who, err := roster.VerifyStatementProof([32]byte(network), st.internal(), purpose, proof, now, d)
	if err != nil {
		return Peer{}, statementError(err)
	}
	return signatoryPeer(who), nil
}
