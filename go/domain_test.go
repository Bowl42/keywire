package keywire

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/roster"
)

func TestDomainIsolation(t *testing.T) {
	a, _ := NewDomain("example.alpha")
	b, _ := NewDomain("example.beta")
	signer := NewSigner([32]byte{1})
	network := GenesisNetwork(signer.Public(), a)
	if network == GenesisNetwork(signer.Public(), b) || network == GenesisNetwork(signer.Public()) {
		t.Fatal("network IDs do not separate domains")
	}
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now
	r, err := OpenRoster(network, MemoryRosterStore(), now, a)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range []Grant{{Kind: GrantOwnerAdd, Signing: signer.Public(), Noise: kp.Public, Name: "Owner"}, {Kind: GrantNode, Name: "Owner"}} {
		if err := r.Grant(signer, g); err != nil {
			t.Fatal(err)
		}
	}
	// Keep the network ID fixed: rejection must check the signature prefix too.
	wrong, _ := OpenRoster(network, MemoryRosterStore(), now, b)
	result, err := wrong.Apply(r.Records())
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range result.Results {
		if input.Accepted || input.Code != "signature" {
			t.Fatalf("wrong-domain record: %+v", input)
		}
	}
	cfg := Config{App: "test", Domain: a, Network: network, Keypair: kp, Signer: signer, Roster: r, Passive: true}
	n, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n.Close() }()
	private := ed25519.NewKeyFromSeed(make([]byte, 32))
	invite, err := n.SignInvite([16]byte{1}, ed25519.PublicKey(private[32:]), []byte("grant"), now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	share, err := n.SignShare([16]byte{1}, Grantee{ID: [32]byte{9}, Anonymous: true}, []byte("grant"), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range [][]byte{invite, share} {
		if _, err := VerifyToken(token, network, now(), a); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyToken(token, network, now(), b); err == nil {
			t.Fatal("wrong-domain token accepted")
		}
	}
	message := inviteMessage(a.String()+" invite v1", make([]byte, 32), [32]byte{9})
	signature := ed25519.Sign(private, message)
	if roster.VerifyBytes([32]byte(private[32:]), signature, inviteMessage(b.String()+" invite v1", make([]byte, 32), [32]byte{9})) {
		t.Fatal("wrong-domain invite accepted")
	}
	cfg.Domain = b
	if other, err := New(cfg); err == nil {
		_ = other.Close()
		t.Fatal("roster domain mismatch accepted")
	}
}

func TestDomainValidation(t *testing.T) {
	for _, value := range []string{"", "has space", "nul\x00", "line\n", "é", "\x7f", strings.Repeat("a", 65)} {
		if _, err := NewDomain(value); err == nil {
			t.Fatalf("accepted %q", value)
		}
	}
	for _, value := range []string{"keywire", "example.alpha", "!~", strings.Repeat("a", 64)} {
		d, err := NewDomain(value)
		if err != nil || d.String() != value {
			t.Fatalf("rejected %q: %v", value, err)
		}
	}
	explicit, _ := NewDomain("keywire")
	if explicit != (Domain{}) {
		t.Fatal("explicit default differs from zero")
	}
}
