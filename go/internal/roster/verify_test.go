package roster

import (
	"math/big"
	"testing"
)

func littleInt(b []byte) *big.Int {
	reversed := append([]byte(nil), b...)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	return new(big.Int).SetBytes(reversed)
}

// Recover x from y, then double three times using the affine Edwards law.
// This checks the blacklist without relying on a second curve library.
func TestSmallOrderPoints(t *testing.T) {
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	mod := func(a *big.Int) *big.Int { return new(big.Int).Mod(a, p) }
	mul := func(a, b *big.Int) *big.Int { return mod(new(big.Int).Mul(a, b)) }
	div := func(a, b *big.Int) *big.Int { return mul(a, new(big.Int).ModInverse(b, p)) }
	one := big.NewInt(1)
	d := div(big.NewInt(-121665), big.NewInt(121666))
	distinct := make(map[string]bool)
	for i, encoding := range smallOrderEncodings {
		t.Run(encoding, func(t *testing.T) {
			key := [32]byte(unhex(t, encoding))
			if validSigningKey(key) {
				t.Fatal("accepted small-order key")
			}
			sign := key[31] >> 7
			key[31] &= 0x7f
			y := littleInt(key[:])
			y2 := mul(y, y)
			x2 := div(new(big.Int).Sub(y2, one), new(big.Int).Add(mul(d, y2), one))
			x := new(big.Int).ModSqrt(x2, p)
			if x == nil {
				t.Fatal("point is not on the curve")
			}
			if x.Bit(0) != uint(sign) {
				x.Sub(p, x)
				x.Mod(x, p)
			}
			distinct[x.String()+","+y.String()] = true
			for range 3 {
				xx, yy, xy := mul(x, x), mul(y, y), mul(x, y)
				term := mul(d, mul(xx, yy))
				x = div(new(big.Int).Mul(big.NewInt(2), xy), new(big.Int).Add(one, term))
				y = div(new(big.Int).Add(yy, xx), new(big.Int).Sub(one, term))
			}
			if x.Sign() != 0 || y.Cmp(one) != 0 {
				t.Fatalf("point %d has order greater than eight", i)
			}
		})
	}
	if len(distinct) != 8 || len(smallOrderEncodings) != 10 {
		t.Fatalf("got %d points, %d encodings", len(distinct), len(smallOrderEncodings))
	}
}

func TestSigningKeyCanonical(t *testing.T) {
	for _, sign := range []byte{0, 0x80} {
		for delta := byte(0); delta < 19; delta++ {
			key := fieldPrime
			key[0] += delta
			key[31] |= sign
			if validSigningKey(key) {
				t.Fatal("accepted y >= p")
			}
		}
	}
	if !validSigningKey(device("node-a").pub) {
		t.Fatal("rejected ordinary key")
	}
}
