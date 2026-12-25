package keywire

import (
	"crypto/ed25519"

	"github.com/openvandra/keywire/go/internal/roster"
)

// Signer is an owner's Ed25519 signing key, with which it signs roster
// records and tokens. The zero Signer signs nothing.
type Signer struct{ private ed25519.PrivateKey }

// NewSigner makes the Signer of an Ed25519 seed.
func NewSigner(seed [32]byte) Signer { return Signer{private: ed25519.NewKeyFromSeed(seed[:])} }

// Public returns the public signing key, zero for the zero Signer.
func (s Signer) Public() [32]byte {
	if len(s.private) == 0 {
		return [32]byte{}
	}
	return [32]byte(s.private[32:])
}

// GenesisNetwork returns the NetworkID of the Network whose first owner
// signs with pub. Omit ds to use the default domain, or pass one Domain.
func GenesisNetwork(pub [32]byte, ds ...Domain) NetworkID {
	return NetworkID(roster.NetworkID(pub, ds...))
}
