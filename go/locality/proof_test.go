package locality

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	keywire "github.com/Bowl42/keywire/go"
	"github.com/Bowl42/keywire/go/nodekit"
)

func TestFreshProofPinsObservedSourceAndNode(t *testing.T) {
	now := time.Now()
	node, err := nodekit.Open(nodekit.MemoryIdentity(), keywire.MemoryRosterStore(), nodekit.Self{Name: "Synthetic"}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	network, host := node.Identity.Network, node.Identity.Keypair.Public
	nonce := [32]byte{1, 2, 3}
	at := netip.MustParseAddrPort("10.23.0.9:7878")
	st, err := keywire.SignStatement(node.Identity.Signer(), network, purpose, statementData(nonce, at))
	if err != nil {
		t.Fatal(err)
	}
	records := node.Roster.SignerProof(node.Identity.Signer().Public())
	response, err := encodeResponse(st, records)
	if err != nil {
		t.Fatal(err)
	}
	prefixes := []netip.Prefix{netip.MustParsePrefix("10.23.0.0/24")}
	proof, err := verify(keywire.Domain{}, network, host, nonce, at.Addr(), response, prefixes, now)
	if err != nil || proof.URL() != "ws://10.23.0.9:7878/ws" {
		t.Fatal(proof, err)
	}
	for _, tc := range []struct {
		name    string
		network keywire.NetworkID
		host    keywire.Key
		nonce   [32]byte
		source  netip.Addr
	}{
		{"wrong network", keywire.NetworkID{9}, host, nonce, at.Addr()},
		{"wrong host", network, keywire.Key{9}, nonce, at.Addr()},
		{"replayed nonce", network, host, [32]byte{9}, at.Addr()},
		{"spoofed source", network, host, nonce, netip.MustParseAddr("10.23.0.10")},
		{"off link", network, host, nonce, netip.MustParseAddr("192.168.1.2")},
		{"loopback", network, host, nonce, netip.MustParseAddr("127.0.0.1")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := verify(keywire.Domain{}, tc.network, tc.host, tc.nonce, tc.source, response, prefixes, now); err == nil {
				t.Fatal("unproved destination authorized")
			}
		})
	}
	bad := append([]byte(nil), response...)
	bad[len(bad)-1] ^= 1
	if _, err = verify(keywire.Domain{}, network, host, nonce, at.Addr(), bad, prefixes, now); err == nil {
		t.Fatal("tampered proof accepted")
	}
	proof.until = now.Add(-time.Second)
	if _, err = proof.DialAnonymous(context.Background(), "synthetic", keywire.Keypair{}, nil); err == nil {
		t.Fatal("expired permission used")
	}
}
func TestResponseBounds(t *testing.T) {
	for _, b := range [][]byte{nil, {1, 0, 0, 0}, make([]byte, maxResponse+1), {1, 255, 255}} {
		if _, _, err := decodeResponse(b); err == nil {
			t.Fatal("malformed response accepted")
		}
	}
}

func TestSharedLocalityVector(t *testing.T) {
	b, err := os.ReadFile("../../testdata/vectors/locality.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Network, Host, Nonce, Response string
		Now                            int64
	}
	if err = json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	decodeHex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	response := decodeHex(v.Response)
	statement, records, err := decodeResponse(response)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := encodeResponse(statement, records)
	if err != nil || !bytes.Equal(encoded, response) {
		t.Fatal("shared vector encoding differs", err)
	}

	proof, err := verify(keywire.Domain{}, keywire.NetworkID(decodeHex(v.Network)), keywire.Key(decodeHex(v.Host)), [32]byte(decodeHex(v.Nonce)), netip.MustParseAddr("10.23.0.9"), decodeHex(v.Response), []netip.Prefix{netip.MustParsePrefix("10.23.0.0/24")}, time.UnixMilli(v.Now))
	if err != nil || proof.URL() != "ws://10.23.0.9:7878/ws" {
		t.Fatal(proof, err)
	}
}

func TestCancelledDiscoveryDoesNotOpenASocket(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Find(ctx, keywire.Domain{}, keywire.NetworkID{}, keywire.Key{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled discovery: %v", err)
	}
	if _, err := Serve(ctx, Options{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled responder: %v", err)
	}
}
