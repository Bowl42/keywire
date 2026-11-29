package keywire

import (
	"bytes"
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Bowl42/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/proto"
)

// knockee takes knocks on one URL and only invites on another.
type knockee struct {
	kp            Keypair
	net           *Network
	knocks, plain string
	codes         chan string
	allow         bool
	// asked hears each pairing Approve was asked about.
	asked chan Pairing
	// relay is its connection to the relay a test registered it at.
	relay *Conn
}

func newKnockee(t *testing.T, allow bool) *knockee {
	t.Helper()
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	k := &knockee{kp: kp, codes: make(chan string, 1), allow: allow, asked: make(chan Pairing, 1)}
	n, err := New(Config{
		App:     testApp,
		Network: testNetwork, Keypair: kp, Limits: DefaultLimits(),
		Roster: networkRoster(t, testNetwork), Signer: testSigner,
		Approve: func(ctx context.Context, p Pairing) Approval {
			k.codes <- p.Code
			k.asked <- p
			return Approval{Allow: k.allow}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	k.net = n
	knocks, plain := httptest.NewServer(n.Knocks()), httptest.NewServer(n)
	t.Cleanup(func() { _ = n.Close(); knocks.Close(); plain.Close() })
	ws := func(s *httptest.Server) string { return "ws" + strings.TrimPrefix(s.URL, "http") }
	k.knocks, k.plain = ws(knocks), ws(plain)
	return k
}

func TestKnockPairsWhereKnocksAreTaken(t *testing.T) {
	node := newKnockee(t, true)
	client := newDevice(t, testNetwork)
	var shown string
	credentials, err := client.net.Pair(testCtx(t), node.knocks, node.kp.Public, nil,
		PairRequest{Kind: PairDevice, Name: "Laptop"}, func(code string) { shown = code })
	if err != nil {
		t.Fatal(err)
	}
	if heard := <-node.codes; heard != shown || len(shown) != 6 {
		t.Fatalf("knockee heard code %q, knocker showed %q", heard, shown)
	}
	// Approve was asked about a knock that came directly.
	if asked := <-node.asked; asked.Method != PairKnock || asked.Relayed || asked.Key != client.kp.Public {
		t.Fatalf("Approve asked about %+v", asked)
	}
	if len(credentials) == 0 {
		t.Fatal("no credentials")
	}
	if role, _, ok := node.net.cfg.Roster.Admit(client.kp.Public); !ok || role != RoleMember {
		t.Fatal("knocker not admitted")
	}
}

func TestKnockRefusals(t *testing.T) {
	req := PairRequest{Kind: PairDevice, Name: "Laptop"}
	node := newKnockee(t, true)
	client := newDevice(t, testNetwork)
	if _, err := client.net.Pair(testCtx(t), node.plain, node.kp.Public, nil, req, nil); err == nil {
		t.Error("knock taken where knocks are not")
	}
	if len(node.codes) != 0 {
		t.Error("a knock where knocks are not was asked about")
	}

	refusing := newKnockee(t, false)
	if _, err := client.net.Pair(testCtx(t), refusing.knocks, refusing.kp.Public, nil, req, nil); err == nil {
		t.Error("refused knock paired")
	}
	if _, _, ok := refusing.net.cfg.Roster.Admit(client.kp.Public); ok {
		t.Error("refused knocker admitted")
	}

	// A Network without Approve takes no knock, even on its knock handler.
	plain := newDevice(t, testNetwork)
	srv := httptest.NewServer(plain.net.Knocks())
	defer srv.Close()
	if _, err := client.net.Pair(testCtx(t), "ws"+strings.TrimPrefix(srv.URL, "http"), plain.kp.Public, nil, req, nil); err == nil {
		t.Error("knock taken without Approve")
	}

	// A Node that takes knocks but has no invite open takes no secret in
	// place of one, there or anywhere.
	for _, url := range []string{node.knocks, node.plain} {
		if _, err := client.net.Pair(testCtx(t), url, node.kp.Public, []byte("0123456789abcdef0123456789abcdef"), req, nil); err == nil {
			t.Error("invite pairing taken with no invite open")
		}
	}
	if len(node.codes) != 0 {
		t.Error("an invite pairing with no invite open was asked about")
	}
}

// Data reaches Approve as the device sent it, whether it knocks or brings
// an invite, and whether it is a device or a Node.
func TestDataReachesApprove(t *testing.T) {
	data := []byte{0, 1, 2, 0xff, 'o', 'k'}
	requests := map[string]PairRequest{
		"device": {Kind: PairDevice, Name: "Laptop", Data: data},
		"node":   {Kind: PairNode, Name: "Studio Mac", SigningKey: NewSigner([32]byte{9}).Public(), Data: data},
	}
	for kind, req := range requests {
		t.Run(kind+" knock", func(t *testing.T) {
			node := newKnockee(t, true)
			client := newSigningDevice(t, testNetwork, pairSignerOf(req))
			if _, err := client.net.Pair(testCtx(t), node.knocks, node.kp.Public, nil, req, nil); err != nil {
				t.Fatal(err)
			}
			<-node.codes
			if asked := <-node.asked; asked.Method != PairKnock || !bytes.Equal(asked.Request.Data, data) || asked.Request.Kind != req.Kind {
				t.Fatalf("Approve asked about %+v", asked)
			}
		})
		t.Run(kind+" invite", func(t *testing.T) {
			inviter := newInviter(t, []byte("0123456789abcdef0123456789abcdef"))
			client := newSigningDevice(t, testNetwork, pairSignerOf(req))
			if _, err := client.net.Pair(testCtx(t), inviter.url, inviter.kp.Public, inviter.secret, req, nil); err != nil {
				t.Fatal(err)
			}
			if asked := <-inviter.asked; asked.Method != PairInvite || !bytes.Equal(asked.Request.Data, data) || asked.Request.Kind != req.Kind {
				t.Fatalf("Approve asked about %+v", asked)
			}
		})
	}
}

// Data is bounded by MaxPairData on both ends, for a device and a Node.
func TestPairDataIsBounded(t *testing.T) {
	signing := NewSigner([32]byte{9}).Public()
	for _, n := range []int{MaxPairData, MaxPairData + 1} {
		for _, req := range []PairRequest{
			{Kind: PairDevice, Name: "Laptop", Data: bytes.Repeat([]byte{'x'}, n)},
			{Kind: PairNode, Name: "Node", SigningKey: signing, Data: bytes.Repeat([]byte{'x'}, n)},
		} {
			fits := n <= MaxPairData
			if _, err := marshalPairRequest(req); (err == nil) != fits {
				t.Errorf("marshal %d bytes of data for kind %d: %v", n, req.Kind, err)
			}
			wire := &wirepb.PairRequest{Kind: wirepb.PairKind(req.Kind), Name: req.Name, Data: req.Data}
			if req.Kind == PairNode {
				wire.SigningKey, wire.SigningProof = signing[:], make([]byte, 64)
			}
			if _, err := readPairRequest(mustWire(t, wire)); (err == nil) != fits {
				t.Errorf("read %d bytes of data for kind %d: %v", n, req.Kind, err)
			}
		}
	}
}

func mustWire(t *testing.T, m proto.Message) []byte {
	t.Helper()
	b, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
