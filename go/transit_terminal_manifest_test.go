package keywire

import (
	"crypto/ed25519"
	"errors"
	"testing"
	"time"
)

func TestTerminalManifestBounds(t *testing.T) {
	sa, _, _ := ed25519.GenerateKey(nil)
	sb, bk, _ := ed25519.GenerateKey(nil)
	route := Corridor{Network: testNetwork, local: true,
		First: TransitEndpoint{URL: "ws://127.0.0.1:1/", Noise: Key{1}, Sign: [32]byte(sa), Generation: 1},
		Last:  TransitEndpoint{URL: "ws://127.0.0.1:2/", Noise: Key{2}, Sign: [32]byte(sb), Generation: 2}}
	seed := [32]byte(bk.Seed())
	now := time.Now()
	for _, ok := range []time.Duration{time.Minute, time.Hour, 23*time.Hour + 59*time.Minute} {
		_, manifest, err := route.TerminalManifest(seed, now.Add(ok))
		if err != nil || !route.verifyManifest(manifest, true, now) {
			t.Fatal(ok, err)
		}
		// Its own lifetime ends it, and only a terminal accepts it.
		if route.verifyManifest(manifest, true, now.Add(ok+2*time.Second)) || route.verifyManifest(manifest, false, now) {
			t.Fatal(ok, "taken beyond its use")
		}
		bad := append([]byte(nil), manifest...)
		bad[len(bad)-1] ^= 1
		if route.verifyManifest(bad, true, now) {
			t.Fatal(ok, "forged manifest taken")
		}
	}
	for _, refused := range []time.Duration{-time.Minute, 0, 24*time.Hour + time.Minute, 48 * time.Hour} {
		if _, _, err := route.TerminalManifest(seed, now.Add(refused)); !errors.Is(err, ErrRefused) {
			t.Fatal(refused, err)
		}
	}
	_, other, _ := ed25519.GenerateKey(nil)
	if _, _, err := route.TerminalManifest([32]byte(other.Seed()), now.Add(time.Hour)); !errors.Is(err, ErrRefused) {
		t.Fatal("a seed that is not the terminal's signed", err)
	}
}
