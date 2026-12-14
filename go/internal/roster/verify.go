package roster

import (
	"encoding/hex"

	"github.com/Bowl42/keywire/go/internal/domain"
)

var fieldPrime = [32]byte{0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}
var scalarOrder = [32]byte{0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10}

// These are the encodings of [i]T, 0 <= i < 8, for the order-eight
// Edwards25519 point T with y = 0x05fc536d880238b13933c6d305acdfd5f098eff289f4c345b027b2c28f95e826.
// Both signs of x are listed. For x = 0, the set sign bit encodes the same
// point, so those two additional encodings are rejected too.
const (
	identityEncoding            = "0100000000000000000000000000000000000000000000000000000000000000"
	identitySignEncoding        = "0100000000000000000000000000000000000000000000000000000000000080"
	orderTwoEncoding            = "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
	orderTwoSignEncoding        = "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	orderFourEncoding           = "0000000000000000000000000000000000000000000000000000000000000000"
	orderFourSignEncoding       = "0000000000000000000000000000000000000000000000000000000000000080"
	orderEightEncoding          = "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"
	orderEightSignEncoding      = "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"
	orderEightOtherEncoding     = "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"
	orderEightOtherSignEncoding = "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"
)

var smallOrderEncodings = [...]string{
	identityEncoding,
	identitySignEncoding,
	orderTwoEncoding,
	orderTwoSignEncoding,
	orderFourEncoding,
	orderFourSignEncoding,
	orderEightEncoding,
	orderEightSignEncoding,
	orderEightOtherEncoding,
	orderEightOtherSignEncoding,
}

var smallOrderKeys = func() [len(smallOrderEncodings)][32]byte {
	var keys [len(smallOrderEncodings)][32]byte
	for i, s := range smallOrderEncodings {
		b, _ := hex.DecodeString(s)
		copy(keys[i][:], b)
	}
	return keys
}()

func lessLE(a, b [32]byte) bool {
	for i := 31; i >= 0; i-- {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

func validSigningKey(key [32]byte) bool {
	y := key
	y[31] &= 0x7f
	if !lessLE(y, fieldPrime) {
		return false
	}
	for _, small := range smallOrderKeys {
		if key == small {
			return false
		}
	}
	return true
}

func verify(ver byte, signer [32]byte, signature []byte, network [32]byte, payload []byte, ds ...domain.Domain) bool {
	var buf [maxSigningDomain + 1 + 32 + MaxPayloadSize]byte
	return VerifyBytes(signer, signature, signedMessage(ver, network, payload, buf[:], ds...))
}

func ValidSigningKey(key [32]byte) bool { return validSigningKey(key) }
