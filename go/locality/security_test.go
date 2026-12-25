package locality

import (
	"context"
	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/nodekit"
	"net"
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
	if len(pending.pending) != 4 {
		t.Fatal("challenge bound", len(pending.pending))
	}
	pending.add(source, nonce)
	if len(pending.pending) != 4 || pending.contains(netip.MustParseAddrPort("10.23.0.1:12345")) {
		t.Fatal("unverified hint did not yield its slot")
	}
	response := responseFor("10.23.0.9")
	if _, err := pending.prove(keywire.Domain{}, network, host, netip.AddrPortFrom(source.Addr(), source.Port()+1), response, prefixes, now); err == nil {
		t.Fatal("reply from unchallenged port accepted")
	}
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

func TestLocalInterfaceAndPrefixBoundaries(t *testing.T) {
	flags := net.FlagUp | net.FlagMulticast | net.FlagBroadcast
	for _, tc := range []struct {
		name    string
		flags   net.Flags
		allowed bool
	}{
		{"en0", flags, true}, {"eth0", flags, true}, {"utun3", flags | net.FlagPointToPoint, false}, {"tunnel", flags | net.FlagPointToPoint, false}, {"tap0", flags, false}, {"wg0", flags, false}, {"en0", flags | net.FlagLoopback, false},
	} {
		if localInterface(net.Interface{Name: tc.name, Flags: tc.flags}) != tc.allowed {
			t.Fatal("interface eligibility", tc)
		}
	}
	for _, tc := range []struct {
		prefix, ip string
		allowed    bool
	}{
		{"10.23.0.0/24", "10.23.0.0", false}, {"10.23.0.0/24", "10.23.0.255", false},
		{"10.23.0.8/31", "10.23.0.8", true}, {"10.23.0.8/31", "10.23.0.9", true}, {"10.23.0.8/31", "10.23.0.10", false},
		{"10.23.0.9/32", "10.23.0.9", true}, {"10.23.0.9/32", "10.23.0.8", false},
	} {
		if onLink(netip.MustParseAddr(tc.ip), []netip.Prefix{netip.MustParsePrefix(tc.prefix)}) != tc.allowed {
			t.Fatal("prefix boundary", tc)
		}
	}
}

func TestChallengeBudgetKeepsLatestProofs(t *testing.T) {
	pending := &challenges{}
	for i := 1; i <= 16; i++ {
		if !pending.add(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 23, 0, byte(i)}), 12345), [32]byte{byte(i)}) {
			t.Fatal("budget exhausted early", i)
		}
		if len(pending.pending) > 4 {
			t.Fatal("too many outstanding challenges")
		}
	}
	if pending.add(netip.MustParseAddrPort("10.23.0.99:12345"), [32]byte{99}) {
		t.Fatal("challenge budget exceeded")
	}
	if pending.contains(netip.MustParseAddrPort("10.23.0.1:12345")) || !pending.contains(netip.MustParseAddrPort("10.23.0.16:12345")) {
		t.Fatal("oldest replacement stopped")
	}
}
