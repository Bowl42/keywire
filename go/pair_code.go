package keywire

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

// pairingCode is the six-digit code both sides of a pairing show, derived
// from the handshake hash: a person comparing them catches a third device
// that pairs with a leaked invite in place of the intended one.
//
// code = big-endian uint32(SHA-256("keywire pairing code v1" | 0 | hash)[:4])
// mod 1_000_000, zero-padded to six digits.
func pairingCode(hash []byte) string {
	h := sha256.New()
	h.Write([]byte("keywire pairing code v1"))
	h.Write([]byte{0})
	h.Write(hash)
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(h.Sum(nil)[:4])%1_000_000)
}
