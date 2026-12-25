package keywire

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/noise"
	"github.com/openvandra/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/proto"
)

var pairSecret = []byte("0123456789abcdef0123456789abcdef")

func pairConfig(t *testing.T) Config {
	t.Helper()
	kp, _ := GenerateKeypair()
	return Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: networkRoster(t, testNetwork), Signer: testSigner, Invites: func() []Invite { return oneInvite(pairSecret) }, Limits: DefaultLimits()}
}

// allowPairing lets every pairing in on keywire's default terms.
func allowPairing(context.Context, Pairing) Approval { return Approval{Allow: true} }

func rawPair(t *testing.T, cfg Config, local Keypair, payload []byte) ([]byte, handshakeResult, error) {
	t.Helper()
	path, hs, result := rawPairWaiting(t, cfg, local, payload)
	ack, err := path.ReadInto(testCtx(t), nil)
	if err == nil {
		err = path.Write(testCtx(t), pairDone)
	}
	got := <-result
	if err != nil {
		return nil, got, err
	}
	_, recv := hs.Ciphers()
	plain, err := recv.Decrypt(nil, nil, ack)
	return plain, got, err
}

// rawPairWaiting runs a dialer's side of a pairing up to waiting for its
// answer, sending no keepalives.
func rawPairWaiting(t *testing.T, cfg Config, local Keypair, payload []byte) (msgPath, *noise.Handshake, <-chan handshakeResult) {
	t.Helper()
	path, _, result := responderPath(t, cfg)
	hs, err := noise.New(noise.Config{Pattern: noise.XXpsk3, Initiator: true, Prologue: prologue(testApp, cfg.Network, patternPair), Static: local.noise(), PSK: pairSecret})
	if err != nil {
		t.Fatal(err)
	}
	first, err := hs.WriteMessage(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := path.Write(testCtx(t), append([]byte{wireVersion, patternPair}, first...)); err != nil {
		t.Fatal(err)
	}
	reply, err := path.ReadInto(testCtx(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hs.ReadMessage(reply); err != nil {
		t.Fatal(err)
	}
	last, err := hs.WriteMessage(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := path.Write(testCtx(t), last); err != nil {
		t.Fatal(err)
	}
	return path, hs, result
}

func TestPairRequestValidationBeforeApproval(t *testing.T) {
	signer := NewSigner([32]byte{44})
	pub := signer.Public()
	for _, req := range []*wirepb.PairRequest{
		{Kind: wirepb.PairKind_PAIR_KIND_NODE, Name: "Joining"},
		{Kind: wirepb.PairKind_PAIR_KIND_NODE, Name: "Joining", SigningKey: make([]byte, 32)},
		{Kind: wirepb.PairKind_PAIR_KIND_NODE, SigningKey: pub[:]},
		{Kind: wirepb.PairKind_PAIR_KIND_DEVICE, SigningKey: pub[:]},
		{Kind: wirepb.PairKind_PAIR_KIND_DEVICE, Name: "bad\nname"},
		{Kind: wirepb.PairKind_PAIR_KIND_DEVICE, Name: strings.Repeat("x", 65)},
		{Kind: wirepb.PairKind_PAIR_KIND_DEVICE},
		{Kind: wirepb.PairKind_PAIR_KIND_DEVICE, Name: "Phone", Data: make([]byte, MaxPairData+1)},
		{Kind: wirepb.PairKind_PAIR_KIND_NODE, Name: "Joining", SigningKey: pub[:], Data: make([]byte, MaxPairData+1)},
		{Kind: 99},
	} {
		t.Run(req.String(), func(t *testing.T) {
			cfg := pairConfig(t)
			cfg.Approve = func(context.Context, Pairing) Approval {
				t.Error("invalid request reached approval")
				return Approval{Allow: true}
			}
			local, _ := GenerateKeypair()
			payload, err := proto.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			if _, got, err := rawPair(t, cfg, local, payload); err == nil || got.err == nil {
				t.Fatal("invalid request paired")
			}
			if _, _, ok := cfg.Roster.Admit(local.Public); ok {
				t.Fatal("invalid request admitted")
			}
		})
	}
}

func TestEmptyPairRequestRefusedBeforeApproval(t *testing.T) {
	cfg := pairConfig(t)
	cfg.Approve = func(context.Context, Pairing) Approval {
		t.Error("empty request reached approval")
		return Approval{Allow: true}
	}
	local, _ := GenerateKeypair()
	if _, got, err := rawPair(t, cfg, local, nil); err == nil || got.err == nil {
		t.Fatal("empty request paired")
	}
	if _, _, ok := cfg.Roster.Admit(local.Public); ok {
		t.Fatal("empty request admitted")
	}
}

func TestPairReturnsCredentials(t *testing.T) {
	for _, kind := range []PairKind{PairDevice, PairNode} {
		t.Run(map[PairKind]string{PairDevice: "device", PairNode: "node"}[kind], func(t *testing.T) {
			cfg := pairConfig(t)
			cfg.Approve = allowPairing
			local, _ := GenerateKeypair()
			signer := NewSigner([32]byte{44})
			req := PairRequest{Kind: kind, Name: "Joiner"}
			role := RoleMember
			if kind == PairNode {
				req.SigningKey = signer.Public()
				role = RoleOwner
			}
			path, _, result := responderPath(t, cfg)
			_, credentials, err := pairHandshake(testCtx(t), testCtx(t), path, testApp, cfg.Network, local, pairSignerOf(req), cfg.Keypair.Public, pairSecret, req, nil, time.Second)
			got := <-result
			if err != nil || got.err != nil || got.peer.Role != role || got.peer.Name != "Joiner" {
				t.Fatalf("pair: %+v %v", got, err)
			}
			wantNode, _ := cfg.Roster.NodeOf(local.Public)
			if got.peer.Node != wantNode || (kind == PairNode && wantNode == (NodeID{})) {
				t.Fatalf("paired peer node = %s, want %s", got.peer.Node, wantNode)
			}
			fresh, err := OpenRoster(testNetwork, MemoryRosterStore(), time.Now)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fresh.Apply(credentials); err != nil {
				t.Fatal(err)
			}
			if admittedRole, name, ok := fresh.Admit(local.Public); !ok || admittedRole != role || name != "Joiner" {
				t.Fatal("pair credentials did not admit joiner")
			}
			if kind == PairNode {
				owners := fresh.Owners()
				found := false
				for _, owner := range owners {
					found = found || owner.SigningKey == signer.Public()
				}
				if !found {
					t.Fatal("node pairing did not add owner")
				}
			}
		})
	}
}

// The Meta an approval sets, here from what the device brought, is its
// own member record's and no other member's.
func TestPairedMetaIsBoundToItsPairing(t *testing.T) {
	cfg := pairConfig(t)
	cfg.Approve = func(_ context.Context, p Pairing) Approval {
		return Approval{Allow: true, Meta: p.Request.Data}
	}
	want := map[Key]string{}
	for _, meta := range []string{"first", "second", ""} {
		local, _ := GenerateKeypair()
		path, _, result := responderPath(t, cfg)
		if _, _, err := pairHandshake(testCtx(t), testCtx(t), path, testApp, cfg.Network, local, Signer{}, cfg.Keypair.Public, pairSecret, PairRequest{Kind: PairDevice, Name: "Phone", Data: []byte(meta)}, nil, time.Second); err != nil {
			t.Fatal(err)
		}
		if got := <-result; got.err != nil {
			t.Fatal(got.err)
		}
		want[local.Public] = meta
	}
	members := cfg.Roster.Members()
	if len(members) != len(want) {
		t.Fatalf("members = %+v", members)
	}
	for _, m := range members {
		if meta, ok := want[m.Key]; !ok || string(m.Meta) != meta {
			t.Fatalf("member %s has Meta %q, want %q", m.Key, m.Meta, meta)
		}
	}
}

func TestRevokedKeyCannotPairAgain(t *testing.T) {
	cfg := pairConfig(t)
	cfg.Approve = allowPairing
	local, _ := GenerateKeypair()
	admitKey(t, cfg.Roster, local.Public)
	grantTest(t, cfg.Roster, testSigner, Grant{Kind: GrantRevoke, Noise: local.Public})
	payload, _ := marshalPairRequest(PairRequest{Kind: PairDevice, Name: "Phone"})
	if ack, got, err := rawPair(t, cfg, local, payload); err == nil || got.err == nil || len(ack) != 0 {
		t.Fatal("revoked key re-paired")
	}
}

func TestPairGrantFailureHasNoAck(t *testing.T) {
	cfg := pairConfig(t)
	cfg.Approve = allowPairing
	store := &failingRosterStore{RosterStore: MemoryRosterStore()}
	if err := store.Save(cfg.Roster.Records()); err != nil {
		t.Fatal(err)
	}
	var err error
	cfg.Roster, err = OpenRoster(testNetwork, store, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	store.err = context.Canceled
	before := cfg.Roster.Records()
	local, _ := GenerateKeypair()
	payload, _ := marshalPairRequest(PairRequest{Kind: PairDevice, Name: "Phone"})
	if _, got, err := rawPair(t, cfg, local, payload); err == nil || got.err == nil {
		t.Fatal("failed grant acknowledged")
	}
	after := cfg.Roster.Records()
	if len(before) != len(after) || !bytes.Equal(before[0], after[0]) {
		t.Fatal("failed grant changed roster")
	}
}

func TestGoPairRequiresExplicitRequest(t *testing.T) {
	if _, err := marshalPairRequest(PairRequest{}); err == nil {
		t.Fatal("Go dialer encoded an empty request")
	}
}

func TestPairApprovalAfterCancellationHasNoGrant(t *testing.T) {
	cfg := pairConfig(t)
	cfg.Limits.PairTimeout = time.Millisecond
	cfg.Approve = func(ctx context.Context, _ Pairing) Approval { <-ctx.Done(); return Approval{Allow: true} }
	local, _ := GenerateKeypair()
	payload, _ := marshalPairRequest(PairRequest{Kind: PairDevice, Name: "Phone"})
	if _, got, err := rawPair(t, cfg, local, payload); err == nil || got.err == nil {
		t.Fatal("cancelled pairing accepted")
	}
	if _, _, ok := cfg.Roster.Admit(local.Public); ok {
		t.Fatal("cancelled approval persisted grant")
	}
}
