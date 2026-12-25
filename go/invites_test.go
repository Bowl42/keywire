package keywire

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/noise"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

// oneInvite is a list of the one invite secret, nil for none.
func oneInvite(secret []byte) []Invite {
	if secret == nil {
		return nil
	}
	return []Invite{{ID: [16]byte{1}, Secret: [32]byte(secret)}}
}

// testInvites is n invites with IDs 1..n and secrets 0x11.., 0x22.., ….
func testInvites(n int) []Invite {
	list := make([]Invite, n)
	for i := range list {
		list[i].ID[0] = byte(i + 1)
		for j := range list[i].Secret {
			list[i].Secret[j] = byte(0x11 * (i + 1))
		}
	}
	return list
}

// pairWithInvites pairs a fresh device holding secret with a Node whose
// open invites are list and that lets every pairing in; it returns the
// pairing Approve saw.
func pairWithInvites(t *testing.T, list func() []Invite, secret []byte) (Pairing, error) {
	t.Helper()
	cfg := pairConfig(t)
	cfg.Invites = list
	seen := make(chan Pairing, 1)
	cfg.Approve = func(_ context.Context, p Pairing) Approval {
		seen <- p
		return Approval{Allow: true}
	}
	local, _ := GenerateKeypair()
	path, _, result := responderPath(t, cfg)
	_, _, err := pairHandshake(testCtx(t), testCtx(t), path, testApp, cfg.Network, local, Signer{}, cfg.Keypair.Public, secret, PairRequest{Kind: PairDevice, Name: "Phone"}, nil, time.Second)
	if got := <-result; err == nil {
		err = got.err
	}
	select {
	case p := <-seen:
		return p, err
	default:
		return Pairing{}, err
	}
}

func TestEveryOpenInviteIsTakenAndReportedByID(t *testing.T) {
	for _, n := range []int{1, MaxInvites} {
		list := testInvites(n)
		for i, inv := range list {
			p, err := pairWithInvites(t, func() []Invite { return list }, inv.Secret[:])
			if err != nil {
				t.Fatalf("%d open, position %d: %v", n, i, err)
			}
			if p.Invite != inv.ID || p.Method != PairInvite {
				t.Fatalf("%d open, position %d reported %x", n, i, p.Invite)
			}
		}
	}
}

func TestWrongSecretClosesWithoutReply(t *testing.T) {
	wrong := bytes.Repeat([]byte{0xee}, 32)
	for _, n := range []int{1, MaxInvites} {
		list := testInvites(n)
		if p, err := pairWithInvites(t, func() []Invite { return list }, wrong); err == nil || p.Method != 0 {
			t.Fatalf("%d open: a wrong secret paired or reached Approve", n)
		}
	}
}

// With no invite open, or an invalid list, the responder sends nothing:
// not even message 2.
func TestNoOpenInviteSendsNothing(t *testing.T) {
	dup := testInvites(2)
	dup[1].ID = dup[0].ID
	dupSecret := testInvites(2)
	dupSecret[1].Secret = dupSecret[0].Secret
	zeroID := testInvites(2)
	zeroID[1].ID = [16]byte{}
	for name, list := range map[string][]Invite{
		"none": nil, "nine": testInvites(MaxInvites + 1), "repeated ID": dup, "repeated secret": dupSecret, "zero ID": zeroID,
	} {
		cfg := pairConfig(t)
		cfg.Invites = func() []Invite { return list }
		cfg.Approve = allowPairing
		local, _ := GenerateKeypair()
		hs, err := noise.New(noise.Config{Pattern: noise.XXpsk3, Initiator: true, Prologue: prologue(testApp, cfg.Network, patternPair), Static: local.noise(), PSK: pairSecret})
		if err != nil {
			t.Fatal(err)
		}
		first, _ := hs.WriteMessage(nil)
		path, _, result := responderPath(t, cfg)
		if err := path.Write(testCtx(t), append([]byte{wireVersion, patternPair}, first...)); err != nil {
			t.Fatal(err)
		}
		if got := <-result; got.err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if reply, err := path.ReadInto(testCtx(t), nil); err == nil {
			t.Fatalf("%s: sent %d bytes", name, len(reply))
		}
	}
}

func TestOpenInvitesRefusesBadLists(t *testing.T) {
	if _, err := openInvites(func() []Invite { return testInvites(MaxInvites) }); err != nil {
		t.Fatal(err)
	}
	var calls int
	big := func() []Invite { calls++; return testInvites(MaxInvites + 1) }
	if _, err := openInvites(big); !errors.Is(err, errInvites) || calls != 1 {
		t.Fatalf("nine invites: %v", err)
	}
	if _, err := openInvites(nil); err == nil {
		t.Fatal("no Invites took a pairing")
	}
	if _, err := New(Config{App: testApp, Network: testNetwork, Keypair: mustKeypair(t, [32]byte{7}), Roster: networkRoster(t, testNetwork), Invites: func() []Invite { return nil }}); err == nil {
		t.Fatal("New took Invites without Approve")
	}
}

// The list is read once, when message 1 arrives: a change before message
// 3 changes nothing for that handshake.
func TestInviteListReadOncePerHandshake(t *testing.T) {
	first, second := testInvites(1), testInvites(3)[2:]
	var calls atomic.Int32
	list := func() []Invite {
		if calls.Add(1) == 1 {
			return first
		}
		return second
	}
	p, err := pairWithInvites(t, list, first[0].Secret[:])
	if err != nil || p.Invite != first[0].ID {
		t.Fatalf("paired %x: %v", p.Invite, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("list read %d times", calls.Load())
	}
}

// inviteHandshake runs a dialer with fixed keys through messages 1 to 3
// against a trial over invites, the responder's ephemeral drawn from seed.
type inviteRun struct {
	msg1, msg2, msg3 []byte
	initiator        *noise.Handshake
	responder        *noise.Handshake
	index            int
}

func runInviteTrial(t *testing.T, responder, initiator noise.Keypair, initEph, seed []byte, pro []byte, invites []Invite, secret []byte, padding []byte, payload []byte) (inviteRun, error) {
	t.Helper()
	dial, err := noise.New(noise.Config{Pattern: noise.XXpsk3, Initiator: true, Prologue: pro, Static: initiator, PSK: secret, Random: bytes.NewReader(initEph)})
	if err != nil {
		t.Fatal(err)
	}
	var r inviteRun
	r.initiator = dial
	if r.msg1, err = dial.WriteMessage(nil); err != nil {
		t.Fatal(err)
	}
	trial, msg2, err := newInviteTrial(bytes.NewReader(seed), pro, responder, r.msg1, invites[0].Secret)
	if err != nil {
		t.Fatal(err)
	}
	r.msg2 = msg2
	if _, err := dial.ReadMessage(msg2); err != nil {
		t.Fatal(err)
	}
	if r.msg3, err = dial.WriteMessage(payload); err != nil {
		t.Fatal(err)
	}
	if padding == nil {
		padding = make([]byte, MaxInvites*32)
		for i := range padding {
			padding[i] = byte(i*7 + 3)
		}
	}
	hs, got, index, err := trial.match(bytes.NewReader(padding), invites, msg2, r.msg3)
	if err != nil {
		return r, err
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("matched payload differs")
	}
	r.responder, r.index = hs, index
	return r, nil
}

func fixedNoiseKey(t *testing.T, b byte) noise.Keypair {
	t.Helper()
	kp, err := noise.GenerateKeypair(bytes.NewReader(bytes.Repeat([]byte{b}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

// The matching try continues as a one-secret handshake would: same hash,
// same transport keys; padding never matches, even padding equal to the
// dialer's secret; message 2 is the same bytes whatever the list.
func TestInviteTrialsMatchTheOneSecretHandshake(t *testing.T) {
	responder, initiator := fixedNoiseKey(t, 1), fixedNoiseKey(t, 2)
	initEph, seed := bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32)
	pro := prologue(testApp, testNetwork, patternPair)
	payload := []byte("request")
	list := testInvites(MaxInvites)
	var msg2 []byte
	for i, inv := range list {
		many, err := runInviteTrial(t, responder, initiator, initEph, seed, pro, list, inv.Secret[:], nil, payload)
		if err != nil || many.index != i {
			t.Fatalf("position %d: index %d, %v", i, many.index, err)
		}
		one, err := runInviteTrial(t, responder, initiator, initEph, seed, pro, []Invite{inv}, inv.Secret[:], nil, payload)
		if err != nil {
			t.Fatal(err)
		}
		if msg2 == nil {
			msg2 = many.msg2
		}
		if !bytes.Equal(many.msg2, msg2) || !bytes.Equal(one.msg2, msg2) {
			t.Fatal("message 2 depends on the list")
		}
		if !bytes.Equal(many.responder.Hash(), one.responder.Hash()) || !bytes.Equal(many.responder.Hash(), many.initiator.Hash()) {
			t.Fatalf("position %d: hashes differ", i)
		}
		sendMany, _ := many.responder.Ciphers()
		sendOne, _ := one.responder.Ciphers()
		a, _ := sendMany.Encrypt(nil, nil, []byte("ping"))
		b, _ := sendOne.Encrypt(nil, nil, []byte("ping"))
		_, recv := many.initiator.Ciphers()
		if !bytes.Equal(a, b) {
			t.Fatalf("position %d: transport keys differ", i)
		}
		if _, err := recv.Decrypt(nil, nil, a); err != nil {
			t.Fatalf("position %d: initiator cannot read: %v", i, err)
		}
	}
	// Two open invites; the dialer's secret is drawn as padding for every
	// other slot: it must not match.
	secret := bytes.Repeat([]byte{0x99}, 32)
	padding := bytes.Repeat(secret, MaxInvites)
	if _, err := runInviteTrial(t, responder, initiator, initEph, seed, pro, testInvites(2), secret, padding, payload); err == nil {
		t.Fatal("a padding slot matched")
	}
}

type inviteVectorCase struct {
	Position  int    `json:"position"`
	Msg1      string `json:"message_1"`
	Msg2      string `json:"message_2"`
	Msg3      string `json:"message_3"`
	Hash      string `json:"handshake_hash"`
	ToInit    string `json:"responder_ping"`
	ToResp    string `json:"initiator_ping"`
	InviteID  string `json:"invite_id"`
	PairingID string `json:"-"`
}

type inviteVector struct {
	Comment       string             `json:"comment"`
	Prologue      string             `json:"prologue"`
	ResponderKey  string             `json:"responder_static_private"`
	InitiatorKey  string             `json:"initiator_static_private"`
	InitiatorEph  string             `json:"initiator_ephemeral_private"`
	ResponderEph  string             `json:"responder_ephemeral_private"`
	Payload       string             `json:"payload"`
	Ping          string             `json:"ping"`
	InviteSecrets []string           `json:"invite_secrets"`
	Cases         []inviteVectorCase `json:"cases"`
}

const inviteVectors = "../testdata/vectors/pairing/invites.json"

// TestInviteVectors pins, for every slot of 8 open invites, the messages,
// hash and transport keys the TypeScript dialer must reproduce.
func TestInviteVectors(t *testing.T) {
	responderSeed, initiatorSeed := bytes.Repeat([]byte{0x21}, 32), bytes.Repeat([]byte{0x42}, 32)
	responder, _ := noise.GenerateKeypair(bytes.NewReader(responderSeed))
	initiator, _ := noise.GenerateKeypair(bytes.NewReader(initiatorSeed))
	initEph, seed := bytes.Repeat([]byte{0x63}, 32), bytes.Repeat([]byte{0x84}, 32)
	pro := prologue("vectors", NetworkID{9}, patternPair)
	payload, err := marshalPairRequest(PairRequest{Kind: PairDevice, Name: "Phone"})
	if err != nil {
		t.Fatal(err)
	}
	list := testInvites(MaxInvites)
	v := inviteVector{
		Comment:      "XXpsk3 pairing against 8 open invites: the responder replays each candidate from message 1 with one ephemeral; *_private are X25519 private keys before clamping",
		Prologue:     hex.EncodeToString(pro),
		ResponderKey: hex.EncodeToString(responderSeed), InitiatorKey: hex.EncodeToString(initiatorSeed),
		InitiatorEph: hex.EncodeToString(initEph), ResponderEph: hex.EncodeToString(seed),
		Payload: hex.EncodeToString(payload), Ping: hex.EncodeToString([]byte("ping")),
	}
	for _, inv := range list {
		v.InviteSecrets = append(v.InviteSecrets, hex.EncodeToString(inv.Secret[:]))
	}
	for i, inv := range list {
		r, err := runInviteTrial(t, responder, initiator, initEph, seed, pro, list, inv.Secret[:], nil, payload)
		if err != nil || r.index != i {
			t.Fatalf("position %d: %v", i, err)
		}
		send, _ := r.responder.Ciphers()
		toInit, _ := send.Encrypt(nil, nil, []byte("ping"))
		isend, _ := r.initiator.Ciphers()
		toResp, _ := isend.Encrypt(nil, nil, []byte("ping"))
		v.Cases = append(v.Cases, inviteVectorCase{
			Position: i, Msg1: hex.EncodeToString(r.msg1), Msg2: hex.EncodeToString(r.msg2), Msg3: hex.EncodeToString(r.msg3),
			Hash: hex.EncodeToString(r.responder.Hash()), ToInit: hex.EncodeToString(toInit), ToResp: hex.EncodeToString(toResp),
			InviteID: hex.EncodeToString(inv.ID[:]),
		})
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	if *guestUpdate {
		if err := os.WriteFile(inviteVectors, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	stored, err := os.ReadFile(inviteVectors)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stored, b) {
		t.Fatalf("%s is stale; run go test -run TestInviteVectors -update", inviteVectors)
	}
}

// Through a relay, as directly: one of 8 open invites pairs and is
// reported by its ID.
func TestOpenInvitesThroughARelay(t *testing.T) {
	list := testInvites(MaxInvites)
	r := relayTestServer(t, RelayConfig{})
	in, node := relayInviter(t, r, 102, nil)
	in.mu.Lock()
	in.extra = list
	in.mu.Unlock()
	via, _, err := pairerConnect(t, r, testNetwork, pairHello(node))
	if err != nil {
		t.Fatal(err)
	}
	status, path := forwardTo(t, via, node)
	if status != wirepb.ForwardStatus_FORWARD_STATUS_OK {
		t.Fatal(status)
	}
	if _, err := pairThrough(t, path, in.kp.Public, list[5].Secret[:], nil); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-in.asked:
		if p.Invite != list[5].ID || !p.Relayed {
			t.Fatalf("pairing %+v", p)
		}
	default:
		t.Fatal("Approve was not asked")
	}
}
