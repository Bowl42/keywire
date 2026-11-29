package keywire

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// relayPairNode is an owner Node, registered at a relay served over
// WebSocket, that takes invites with relayPairSecret and lets every knock
// in, telling each pairing's code on codes.
type relayPairNode struct {
	relay *Relay
	kp    Keypair
	net   *Network
	node  NodeID
	url   string
	codes chan string
}

func newRelayPairNode(t testing.TB, cfg RelayConfig) *relayPairNode {
	t.Helper()
	r := relayTestServer(t, cfg)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	p := &relayPairNode{relay: r, url: "ws" + strings.TrimPrefix(srv.URL, "http") + "/", codes: make(chan string, 8)}
	var err error
	if p.kp, err = GenerateKeypair(); err != nil {
		t.Fatal(err)
	}
	roster := networkRoster(t, testNetwork)
	grantTest(t, roster, testSigner, Grant{Kind: GrantOwnerAdd, Signing: NewSigner([32]byte{111}).Public(), Noise: p.kp.Public, Name: "Studio Mac"})
	p.net, err = New(Config{
		App: testApp, Network: testNetwork, Keypair: p.kp, Roster: roster, Signer: testSigner, Limits: DefaultLimits(),
		Invites:      func() []Invite { return oneInvite(relayPairSecret) },
		Approve:      func(_ context.Context, pr Pairing) Approval { p.codes <- pr.Code; return Approval{Allow: true} },
		RelayPairing: RelayPairInvite | RelayPairKnock,
		Relays:       func() []string { return []string{p.url} },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.net.Close() })
	p.node = nodeOf(p.net, p.kp.Public)
	waitFor(t, "the Node to register at the relay", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return len(r.nodes) == 1
	})
	return p
}

// A device that reaches a Node only through its relay pairs with an invite
// or a knock, and the Node takes the Conn as the device it admitted.
func TestPairRelay(t *testing.T) {
	p := newRelayPairNode(t, RelayConfig{})
	for name, secret := range map[string][]byte{"invite": relayPairSecret, "knock": nil} {
		t.Run(name, func(t *testing.T) {
			d := newDevice(t, testNetwork)
			var shown string
			credentials, err := d.net.PairRelay(testCtx(t), p.url, p.node, p.kp.Public, secret, PairRequest{Kind: PairDevice, Name: "Phone"}, func(code string) { shown = code })
			if err != nil {
				t.Fatal(err)
			}
			c := pairedConn(t, d.net, p.kp.Public)
			if code := <-p.codes; code != shown {
				t.Fatalf("codes differ: %s, %s", code, shown)
			}
			if err := checkPairCredentials(testNetwork, credentials, d.kp.Public, PairDevice, [32]byte{}, time.Now()); err != nil {
				t.Fatal(err)
			}
			if !c.Peer().Relayed || c.Peer().Key != p.kp.Public {
				t.Fatalf("paired peer %+v", c.Peer())
			}
			accepted, err := acceptFrom(testCtx(t), p.net, d.kp.Public)
			if err != nil {
				t.Fatal(err)
			}
			if accepted.Peer().Role != RoleMember || !accepted.Peer().Relayed {
				t.Fatalf("accepted %+v", accepted.Peer())
			}
			echo(t, c, accepted)
			_ = c.Close()
			waitFor(t, "the Node's end to close", func() bool {
				select {
				case <-accepted.Done():
					return true
				default:
					return false
				}
			})
		})
	}
}

func TestPairRelayRefusals(t *testing.T) {
	p := newRelayPairNode(t, RelayConfig{})
	d := newDevice(t, testNetwork)
	req := PairRequest{Kind: PairDevice, Name: "Phone"}
	pair := func(url string, node NodeID, remote Key, secret []byte) error {
		_, err := d.net.PairRelay(testCtx(t), url, node, remote, secret, req, nil)
		return err
	}
	for name, err := range map[string]error{
		"not a ws URL": pair("https://relay.example/", p.node, p.kp.Public, nil),
		"zero Node id": pair(p.url, NodeID{}, p.kp.Public, nil),
		"unknown Node": pair(p.url, NodeID{9}, p.kp.Public, nil),
		"wrong secret": pair(p.url, p.node, p.kp.Public, make([]byte, 32)),
		"another key":  pair(p.url, p.node, d.kp.Public, relayPairSecret),
	} {
		if err == nil {
			t.Errorf("%s: paired", name)
		}
	}
	if err := pair(p.url, p.node, p.kp.Public, relayPairSecret); err != nil {
		t.Fatalf("pairing after refusals: %v", err)
	}
}
