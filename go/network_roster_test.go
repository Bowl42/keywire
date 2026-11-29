package keywire

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDialSendsRosterCredentials(t *testing.T) {
	responder, _ := GenerateKeypair()
	dialer, _ := GenerateKeypair()
	signer := NewSigner([32]byte{43})
	source := networkRoster(t, testNetwork)
	grantTest(t, source, testSigner, Grant{Kind: GrantOwnerAdd, Signing: testSigner.Public(), Noise: responder.Public, Name: "Responder"})
	grantTest(t, source, testSigner, Grant{Kind: GrantOwnerAdd, Signing: signer.Public(), Noise: Key{43}, Name: "Second node"})
	grantTest(t, source, signer, Grant{Kind: GrantMember, Noise: dialer.Public, Name: "New phone", Expires: time.Now().Add(time.Hour)})
	store := MemoryRosterStore()
	roster, err := OpenRoster(testNetwork, store, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	server, err := New(Config{App: testApp, Network: testNetwork, Keypair: responder, Roster: roster, Limits: DefaultLimits()})
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(Config{App: testApp, Network: testNetwork, Keypair: dialer, Roster: source, Limits: DefaultLimits()})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(server)
	t.Cleanup(func() { _ = client.Close(); _ = server.Close(); srv.Close() })
	conn, err := client.dial(testCtx(t), "ws"+strings.TrimPrefix(srv.URL, "http"), responder.Public)
	if err != nil {
		t.Fatal(err)
	}
	if conn.Peer().Role != RoleOwner || conn.Peer().Name != "Responder" || conn.Peer().Node != nodeOf(client, responder.Public) {
		t.Fatalf("dialed peer: %+v", conn.Peer())
	}
	accepted, err := server.acceptConn(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if accepted.Peer().Role != RoleMember || accepted.Peer().Name != "New phone" || accepted.Peer().Node != (NodeID{}) {
		t.Fatalf("accepted peer: %+v", accepted.Peer())
	}
	fresh, err := OpenRoster(testNetwork, store, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := fresh.Admit(dialer.Public); !ok {
		t.Fatal("responder did not persist credential chain")
	}
}
