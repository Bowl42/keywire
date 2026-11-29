package keywire

import (
	"context"
	"testing"

	"github.com/Bowl42/keywire/go/internal/wirepb"
)

// relayKnockee is an owner Node registered at r that takes
// knocks, letting them in when allow, and invites with relayPairSecret,
// through its relays as relayPairing chooses.
func relayKnockee(t *testing.T, r *Relay, seed byte, allow bool, relayPairing RelayPairing) (*knockee, NodeID) {
	t.Helper()
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	k := &knockee{kp: kp, codes: make(chan string, 4), allow: allow, asked: make(chan Pairing, 4)}
	n, err := New(Config{
		App:     testApp,
		Network: testNetwork, Keypair: kp, Limits: DefaultLimits(),
		Roster: networkRoster(t, testNetwork), Signer: testSigner,
		Invites: func() []Invite { return oneInvite(relayPairSecret) },
		Approve: func(ctx context.Context, p Pairing) Approval {
			if p.Method == PairInvite {
				return Approval{Allow: true}
			}
			k.codes <- p.Code
			k.asked <- p
			return Approval{Allow: k.allow}
		},
		RelayPairing: relayPairing,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	k.net = n
	grantTest(t, n.cfg.Roster, testSigner, Grant{Kind: GrantOwnerAdd, Signing: NewSigner([32]byte{seed}).Public(), Noise: kp.Public, Name: "Studio Mac"})
	k.relay, _ = relayTestConnect(t, r, n)
	node := nodeOf(n, kp.Public)
	if node == (NodeID{}) {
		t.Fatal("knockee has no Node id")
	}
	return k, node
}

func knockHello(node NodeID) *wirepb.RelayHello {
	return &wirepb.RelayHello{PairNode: node[:], Knock: true}
}

// A knock through a relay reaches the Node, which decides; the relay asks
// nothing of where the device is.
func TestRelayKnock(t *testing.T) {
	r := relayTestServer(t, RelayConfig{})
	k, node := relayKnockee(t, r, 101, true, RelayPairInvite|RelayPairKnock)
	via, _, err := pairerConnect(t, r, testNetwork, knockHello(node))
	if err != nil {
		t.Fatal(err)
	}
	status, path := forwardTo(t, via, node)
	if status != wirepb.ForwardStatus_FORWARD_STATUS_OK {
		t.Fatal(status)
	}
	var shown string
	credentials, err := pairThrough(t, path, k.kp.Public, nil, func(code string) { shown = code })
	if err != nil {
		t.Fatal(err)
	}
	if heard := <-k.codes; heard != shown || len(credentials) == 0 {
		t.Fatalf("knock through the relay: heard %q, shown %q", heard, shown)
	}
	if asked := <-k.asked; asked.Method != PairKnock || !asked.Relayed {
		t.Fatalf("Approve asked about %+v", asked)
	}
}

func TestRelayKnockRefusals(t *testing.T) {
	t.Run("invite on the knock service", func(t *testing.T) {
		r := relayTestServer(t, RelayConfig{})
		k, node := relayKnockee(t, r, 101, true, RelayPairInvite|RelayPairKnock)
		via, _, err := pairerConnect(t, r, testNetwork, knockHello(node))
		if err != nil {
			t.Fatal(err)
		}
		_, path := forwardTo(t, via, node)
		if _, err := pairThrough(t, path, k.kp.Public, relayPairSecret, nil); err == nil {
			t.Fatal("invite pairing taken on the knock service")
		}
	})
	t.Run("refused by the person", func(t *testing.T) {
		r := relayTestServer(t, RelayConfig{})
		k, node := relayKnockee(t, r, 101, false, RelayPairInvite|RelayPairKnock)
		via, _, err := pairerConnect(t, r, testNetwork, knockHello(node))
		if err != nil {
			t.Fatal(err)
		}
		_, path := forwardTo(t, via, node)
		if _, err := pairThrough(t, path, k.kp.Public, nil, nil); err == nil {
			t.Fatal("refused knock paired")
		}
		if _, _, ok := k.net.cfg.Roster.Admit(Key{}); ok {
			t.Fatal("refused knock admitted")
		}
	})
	// RelayPairing zero takes invites alone through relays.
	t.Run("Node that takes no knocks through relays", func(t *testing.T) {
		r := relayTestServer(t, RelayConfig{})
		in, node := relayInviter(t, r, 101, nil)
		via, _, err := pairerConnect(t, r, testNetwork, knockHello(node))
		if err != nil {
			t.Fatal(err)
		}
		// The Node resets the stream at once, which may be before the relay
		// tells its status.
		if _, path, err := tryForward(t, via, node); err == nil {
			if _, err := pairThrough(t, path, in.kp.Public, nil, nil); err == nil {
				t.Fatal("knock taken by a Node with RelayPairing zero")
			}
		}
		if len(in.asked) != 0 {
			t.Fatal("Approve asked about a knock RelayPairing does not take")
		}
	})
	t.Run("RelayPairing without knocks", func(t *testing.T) {
		r := relayTestServer(t, RelayConfig{})
		k, node := relayKnockee(t, r, 101, true, RelayPairInvite)
		via, _, err := pairerConnect(t, r, testNetwork, knockHello(node))
		if err != nil {
			t.Fatal(err)
		}
		if _, path, err := tryForward(t, via, node); err == nil {
			if _, err := pairThrough(t, path, k.kp.Public, nil, nil); err == nil {
				t.Fatal("knock taken through a relay against RelayPairing")
			}
		}
		if len(k.codes) != 0 {
			t.Fatal("Approve asked about a knock RelayPairing does not take")
		}
	})
}
