package nodekit_test

import (
	"context"
	"crypto/ecdh"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/nodekit"
)

type admitAll struct{}

func (admitAll) Admit([16]byte, keywire.Grantee) ([]byte, time.Time, bool) {
	return []byte("grant"), time.Time{}, true
}

func (admitAll) Accept(context.Context, keywire.AcceptRequest) ([]byte, error) {
	return nil, keywire.ErrRefused
}

func key(t *testing.T, seed byte) keywire.Keypair {
	t.Helper()
	var raw [32]byte
	raw[1] = seed
	private, err := ecdh.X25519().NewPrivateKey(raw[:])
	if err != nil {
		t.Fatal(err)
	}
	return keywire.Keypair{Private: raw, Public: keywire.Key(private.PublicKey().Bytes())}
}

func ownedRoster(t *testing.T, seed byte) (*keywire.Roster, keywire.Signer, keywire.NetworkID) {
	t.Helper()
	signer := keywire.NewSigner([32]byte{seed})
	id := keywire.GenesisNetwork(signer.Public())
	r, err := keywire.OpenRoster(id, keywire.MemoryRosterStore(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Grant(signer, keywire.Grant{Kind: keywire.GrantOwnerAdd, Signing: signer.Public(), Noise: key(t, seed).Public, Node: keywire.NodeID{seed}, Name: "Synthetic owner"}); err != nil {
		t.Fatal(err)
	}
	return r, signer, id
}

// A tracked guest Network whose file is lost, once its guest roster is no
// longer held, refuses its guests: a revoked one does not get back in.
func TestGuestRosterDirLostFileFailsClosed(t *testing.T) {
	dir := t.TempDir()
	served, signer, servedID := ownedRoster(t, 90)
	node, err := keywire.New(keywire.Config{App: "test", Network: servedID, Keypair: key(t, 90), Signer: signer, Roster: served, Guests: admitAll{}, GuestRosters: nodekit.GuestRosterDir(dir), Passive: true, LoopbackSecretFile: filepath.Join(t.TempDir(), "loopback-secret")})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(node)
	t.Cleanup(func() { server.Close(); _ = node.Close() })
	url := "ws" + strings.TrimPrefix(server.URL, "http")
	base, genesis, guestID := ownedRoster(t, 30)
	a, b := key(t, 31), key(t, 32)
	for _, k := range []keywire.Keypair{a, b} {
		if err := base.Grant(genesis, keywire.Grant{Kind: keywire.GrantMember, Noise: k.Public, Name: "Synthetic member", Expires: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := base.Grant(genesis, keywire.Grant{Kind: keywire.GrantRevoke, Noise: a.Public}); err != nil {
		t.Fatal(err)
	}
	device := func(k keywire.Keypair) *keywire.Network {
		r, err := keywire.OpenRoster(guestID, keywire.MemoryRosterStore(), time.Now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.Apply(base.Records()); err != nil {
			t.Fatal(err)
		}
		n, err := keywire.New(keywire.Config{App: "test", Network: guestID, Keypair: k, Roster: r, Passive: true, LoopbackSecretFile: filepath.Join(t.TempDir(), "loopback-secret")})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close() })
		return n
	}
	share, err := node.SignShare([16]byte{1}, keywire.Grantee{ID: [32]byte(guestID)}, []byte("grant"), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	dial := func(n *keywire.Network) (*keywire.Conn, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return n.DialGuest(ctx, url, servedID, key(t, 90).Public, share)
	}
	// b tracks its Network and pushes the revoke of a.
	cb, err := dial(device(b))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, guestFile(guestID))
	deadline := time.Now().Add(5 * time.Second)
	for {
		if b, err := os.ReadFile(path); err == nil && len(b) > len(`{"version":1,"records":[]}`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the push was not saved")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := dial(device(a)); err == nil {
		t.Fatal("the revoked guest got in")
	}
	_ = cb.Close()
	// Once no connection holds the guest roster, its file is lost.
	time.Sleep(500 * time.Millisecond)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := dial(device(a)); err == nil {
		t.Fatal("the revoked guest got in once its Network's file was lost")
	}
	if _, err := dial(device(b)); err == nil {
		t.Fatal("a guest got in though its Network's file was lost")
	}
}

func guestFile(id keywire.NetworkID) string {
	const digits = "0123456789abcdef"
	var b strings.Builder
	for _, c := range id {
		b.WriteByte(digits[c>>4])
		b.WriteByte(digits[c&15])
	}
	return b.String() + ".json"
}
