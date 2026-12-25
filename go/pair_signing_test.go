package keywire

import (
	"bytes"
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/noise"
	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/proto"
)

// pairSigners are the signers tests state keys of.
var pairSigners = []Signer{testSigner, NewSigner([32]byte{9}), NewSigner([32]byte{44}), NewSigner([32]byte{45}), NewSigner([32]byte{46})}

// pairSignerOf is the signer holding the key req states, if any.
func pairSignerOf(req PairRequest) Signer {
	for _, s := range pairSigners {
		if s.Public() == req.SigningKey {
			return s
		}
	}
	return Signer{}
}

// memberRecordOf is the payload of the member record the credentials give
// first.
func memberRecordOf(t *testing.T, credentials [][]byte) *wirepb.RecordPayload {
	t.Helper()
	if len(credentials) == 0 || len(credentials[0]) < roster.EnvelopeHeaderSize {
		t.Fatal("no credentials")
	}
	var p wirepb.RecordPayload
	if err := proto.Unmarshal(credentials[0][roster.EnvelopeHeaderSize:], &p); err != nil {
		t.Fatal(err)
	}
	return &p
}

// A device stating a signing key it proves is granted a member record that
// carries it; at any invite's place, as every candidate shares the binding.
func TestPairGrantsStatedSigningKey(t *testing.T) {
	signer := NewSigner([32]byte{46})
	for _, at := range []int{0, 2} {
		cfg := pairConfig(t)
		invites := testInvites(3)
		cfg.Invites = func() []Invite { return invites }
		cfg.Approve = allowPairing
		local, _ := GenerateKeypair()
		req := PairRequest{Kind: PairDevice, Name: "Phone", SigningKey: signer.Public()}
		path, _, result := responderPath(t, cfg)
		_, credentials, err := pairHandshake(testCtx(t), testCtx(t), path, testApp, cfg.Network, local, signer, cfg.Keypair.Public, invites[at].Secret[:], req, nil, time.Second)
		if got := <-result; err != nil || got.err != nil {
			t.Fatalf("invite %d: %v %v", at, err, got.err)
		}
		if p, pub := memberRecordOf(t, credentials), signer.Public(); !bytes.Equal(p.SubjectSigningKey, pub[:]) {
			t.Fatalf("invite %d: record carries %x", at, p.SubjectSigningKey)
		}
		members := cfg.Roster.Members()
		if len(members) != 1 || members[0].SigningKey != signer.Public() {
			t.Fatalf("invite %d: members %+v", at, members)
		}
	}
}

// A device stating no key is granted the member record it always was.
func TestPairWithoutSigningKeyGrantsPlainRecord(t *testing.T) {
	cfg := pairConfig(t)
	cfg.Approve = allowPairing
	local, _ := GenerateKeypair()
	path, _, result := responderPath(t, cfg)
	_, credentials, err := pairHandshake(testCtx(t), testCtx(t), path, testApp, cfg.Network, local, Signer{}, cfg.Keypair.Public, pairSecret, PairRequest{Kind: PairDevice, Name: "Phone"}, nil, time.Second)
	if got := <-result; err != nil || got.err != nil {
		t.Fatal(err, got.err)
	}
	p := memberRecordOf(t, credentials)
	if p.SubjectSigningKey != nil {
		t.Fatalf("record carries %x", p.SubjectSigningKey)
	}
	want := &wirepb.RecordPayload{Kind: p.Kind, Seq: p.Seq, SubjectNoiseKey: local.Public[:], ExpiresMs: p.ExpiresMs, Name: "Phone"}
	a, _ := proto.MarshalOptions{Deterministic: true}.Marshal(want)
	if !bytes.Equal(credentials[0][roster.EnvelopeHeaderSize:], a) {
		t.Fatal("record differs from a member record without a signing key")
	}
}

// rawProvedPair runs a dialer's side of an invite pairing, building its
// payload from the handshake hash after message 2, and reports whether the
// pairing reached Approve and admitted local.
func rawProvedPair(t *testing.T, kind PairKind, payload func(binding []byte, local Key) []byte) (asked bool, admitted bool) {
	t.Helper()
	cfg := pairConfig(t)
	cfg.Approve = func(context.Context, Pairing) Approval {
		asked = true
		return Approval{Allow: true}
	}
	local, _ := GenerateKeypair()
	path, _, result := responderPath(t, cfg)
	hs, err := noise.New(noise.Config{Pattern: noise.XXpsk3, Initiator: true, Prologue: prologue(testApp, cfg.Network, patternPair), Static: local.noise(), PSK: pairSecret})
	if err != nil {
		t.Fatal(err)
	}
	first, _ := hs.WriteMessage(nil)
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
	last, _ := hs.WriteMessage(payload(bytes.Clone(hs.Hash()), local.Public))
	if err := path.Write(testCtx(t), last); err != nil {
		t.Fatal(err)
	}
	ack, err := path.ReadInto(testCtx(t), nil)
	if err == nil && len(ack) > 0 {
		_ = path.Write(testCtx(t), pairDone)
	}
	got := <-result
	_, _, admitted = cfg.Roster.Admit(local.Public)
	if got.err == nil != admitted {
		t.Fatalf("responder error %v, admitted %v", got.err, admitted)
	}
	return asked, admitted
}

// Every proof that does not bind the stated key to this handshake and this
// dialer is refused before Approve, for a device and for a Node.
func TestPairRefusesUnprovenSigningKey(t *testing.T) {
	signer, other := NewSigner([32]byte{46}), NewSigner([32]byte{45})
	pub := signer.Public()
	sign := func(s Signer, msg []byte) []byte {
		sig, err := roster.SignBytes(s.private, msg)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	cases := map[string]func(binding []byte, local Key) (key, proof []byte){
		"valid":       func(b []byte, l Key) ([]byte, []byte) { return pub[:], sign(signer, signingKeyMessage(b, l)) },
		"missing":     func(b []byte, l Key) ([]byte, []byte) { return pub[:], nil },
		"without key": func(b []byte, l Key) ([]byte, []byte) { return nil, sign(signer, signingKeyMessage(b, l)) },
		"63 bytes": func(b []byte, l Key) ([]byte, []byte) {
			return pub[:], sign(signer, signingKeyMessage(b, l))[:63]
		},
		"another key": func(b []byte, l Key) ([]byte, []byte) { return pub[:], sign(other, signingKeyMessage(b, l)) },
		"another binding": func(b []byte, l Key) ([]byte, []byte) {
			replayed := bytes.Clone(b)
			replayed[0] ^= 1
			return pub[:], sign(signer, signingKeyMessage(replayed, l))
		},
		"another noise key": func(b []byte, l Key) ([]byte, []byte) {
			l[0] ^= 1
			return pub[:], sign(signer, signingKeyMessage(b, l))
		},
		"another domain": func(b []byte, l Key) ([]byte, []byte) {
			d, _ := NewDomain("example")
			return pub[:], sign(signer, signingKeyMessage(b, l, d))
		},
	}
	for _, kind := range []PairKind{PairDevice, PairNode} {
		for name, build := range cases {
			t.Run(map[PairKind]string{PairDevice: "device", PairNode: "node"}[kind]+"/"+name, func(t *testing.T) {
				asked, admitted := rawProvedPair(t, kind, func(binding []byte, local Key) []byte {
					key, proof := build(binding, local)
					b, err := proto.Marshal(&wirepb.PairRequest{Kind: wirepb.PairKind(kind), Name: "Joiner", SigningKey: key, SigningProof: proof})
					if err != nil {
						t.Fatal(err)
					}
					return b
				})
				if want := name == "valid"; asked != want || admitted != want {
					t.Fatalf("asked %v, admitted %v", asked, admitted)
				}
			})
		}
	}
}

// The dialer refuses an ack whose record lacks the key it stated, or
// carries another, and one that carries a key it did not state.
func TestPairCredentialsCarryStatedKey(t *testing.T) {
	signer := NewSigner([32]byte{46})
	device, _ := GenerateKeypair()
	r := networkRoster(t, testNetwork)
	grant := func(key [32]byte) [][]byte {
		if err := r.Grant(testSigner, Grant{Kind: GrantMember, Noise: device.Public, Name: "Phone", Signing: key, Expires: time.Now().Add(time.Hour + time.Duration(key[0])*time.Minute)}); err != nil {
			t.Fatal(err)
		}
		return r.Credentials(device.Public)
	}
	now := time.Now()
	plain := grant([32]byte{})
	if err := checkPairCredentials(testNetwork, plain, device.Public, PairDevice, signer.Public(), now); err == nil {
		t.Fatal("took a record lacking the stated key")
	}
	if err := checkPairCredentials(testNetwork, plain, device.Public, PairDevice, [32]byte{}, now); err != nil {
		t.Fatal(err)
	}
	carried := grant(signer.Public())
	if err := checkPairCredentials(testNetwork, carried, device.Public, PairDevice, signer.Public(), now); err != nil {
		t.Fatal(err)
	}
	if err := checkPairCredentials(testNetwork, carried, device.Public, PairDevice, NewSigner([32]byte{45}).Public(), now); err == nil {
		t.Fatal("took a record carrying another key")
	}
	if err := checkPairCredentials(testNetwork, carried, device.Public, PairDevice, [32]byte{}, now); err == nil {
		t.Fatal("took a record carrying a key not stated")
	}
}

// A device pairing through a relay states its key as it does directly,
// with an invite and with a knock.
func TestPairRelayGrantsStatedSigningKey(t *testing.T) {
	p := newRelayPairNode(t, RelayConfig{})
	signer := NewSigner([32]byte{46})
	for name, secret := range map[string][]byte{"invite": relayPairSecret, "knock": nil} {
		t.Run(name, func(t *testing.T) {
			d := newSigningDevice(t, testNetwork, signer)
			req := PairRequest{Kind: PairDevice, Name: "Phone", SigningKey: signer.Public()}
			credentials, err := d.net.PairRelay(testCtx(t), p.url, p.node, p.kp.Public, secret, req, nil)
			if err != nil {
				t.Fatal(err)
			}
			<-p.codes
			if err := checkPairCredentials(testNetwork, credentials, d.kp.Public, PairDevice, signer.Public(), time.Now()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Pair refuses, before dialing, a key its Signer does not hold.
func TestPairRefusesKeyItDoesNotHold(t *testing.T) {
	d := newDevice(t, testNetwork)
	req := PairRequest{Kind: PairDevice, Name: "Phone", SigningKey: NewSigner([32]byte{46}).Public()}
	_, err := d.net.Pair(testCtx(t), "ws://127.0.0.1:1/", Key{1}, pairSecret, req, nil)
	if err == nil || !strings.Contains(err.Error(), "Config.Signer") {
		t.Fatalf("Pair: %v", err)
	}
}

// newSigningDevice is newDevice with s as its Config.Signer.
func newSigningDevice(t testing.TB, network NetworkID, s Signer) *device {
	t.Helper()
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	n, err := New(Config{App: testApp, Network: network, Keypair: kp, Roster: networkRoster(t, network), Signer: s, Limits: DefaultLimits()})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(n)
	t.Cleanup(func() { _ = n.Close(); srv.Close() })
	return &device{kp: kp, net: n, url: "ws" + strings.TrimPrefix(srv.URL, "http")}
}
