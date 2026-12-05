package locality

import (
	"context"
	keywire "github.com/Bowl42/keywire/go"
	"github.com/Bowl42/keywire/go/nodekit"
	"net/netip"
	"testing"
	"time"
)

func TestSignedForbiddenAddressesAndReplay(t *testing.T) {
	now := time.Now()
	node, err := nodekit.Open(nodekit.MemoryIdentity(), keywire.MemoryRosterStore(), nodekit.Self{Name: "Synthetic"}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	network, host := node.Identity.Network, node.Identity.Keypair.Public
	nonce := [32]byte{4}
	prefixes := []netip.Prefix{netip.MustParsePrefix("10.23.0.0/24"), netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("240.0.0.0/4")}
	responseFor := func(ip string) []byte {
		st, err := keywire.SignStatement(node.Identity.Signer(), network, purpose, statementData(nonce, netip.AddrPortFrom(netip.MustParseAddr(ip), 7878)))
		if err != nil {
			t.Fatal(err)
		}
		b, err := encodeResponse(st, node.Roster.SignerProof(node.Identity.Signer().Public()))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, ip := range []string{"192.168.1.2", "127.0.0.1", "10.23.0.0", "10.23.0.255", "0.1.2.3", "240.1.2.3"} {
		t.Run(ip, func(t *testing.T) {
			if _, err := verify(keywire.Domain{}, network, host, nonce, netip.MustParseAddr(ip), responseFor(ip), prefixes, now); err == nil {
				t.Fatal("signed forbidden source authorized")
			}
		})
	}
	source := netip.MustParseAddrPort("10.23.0.9:12345")
	pending := &challenges{}
	for i := 1; i <= 4; i++ {
		pending.add(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 23, 0, byte(i)}), 12345), [32]byte{byte(i)})
	}
	pending.add(source, nonce)
	response := responseFor("10.23.0.9")
	proof, err := pending.prove(keywire.Domain{}, network, host, source, response, prefixes, now)
	if err != nil {
		t.Fatal("spoofed hints prevented valid proof", err)
	}
	if _, err := pending.prove(keywire.Domain{}, network, host, source, response, prefixes, now); err == nil {
		t.Fatal("replayed valid response accepted twice")
	}
	for _, dest := range []string{"10.23.0.9:7879", "10.23.0.10:7878", "8.8.8.8:7878"} {
		if err := proof.policy()(context.Background(), netip.MustParseAddrPort(dest)); err == nil {
			t.Fatal("policy admitted", dest)
		}
	}
	if err := proof.policy()(context.Background(), proof.at); err != nil {
		t.Fatal(err)
	}
}
