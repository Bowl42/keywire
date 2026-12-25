package keywire

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/noise"
)

// The responder's second IK message carries nothing; a dialer refuses one
// that carries something.
func TestDialRefusesPayloadInMessage2(t *testing.T) {
	for _, payload := range [][]byte{nil, []byte("x")} {
		server, err := GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		client, err := GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		a, b := net.Pipe()
		local, remote := newFramedStream(a), newFramedStream(b)
		go func() {
			defer func() { _ = remote.Close() }()
			hs, err := noise.New(noise.Config{Pattern: noise.IK, Prologue: prologue(testApp, testNetwork, patternIK), Static: server.noise()})
			if err != nil {
				return
			}
			first, err := remote.ReadInto(testCtx(t), nil)
			if err != nil || len(first) < headerSize {
				return
			}
			if _, err := hs.ReadMessage(first[headerSize:]); err != nil {
				return
			}
			reply, err := hs.WriteMessage(payload)
			if err != nil {
				return
			}
			_ = remote.Write(testCtx(t), reply)
		}()
		_, err = dialHandshake(testCtx(t), local, testApp, testNetwork, client, server.Public, nil, 0)
		_ = local.Close()
		if (err == nil) != (payload == nil) {
			t.Fatalf("payload %q: %v", payload, err)
		}
	}
}

// The same holds for pairing: the responder's second message is empty.
func TestPairRefusesPayloadInMessage2(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	for _, payload := range [][]byte{nil, []byte("x")} {
		server, err := GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		client, err := GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		a, b := net.Pipe()
		local, remote := newFramedStream(a), newFramedStream(b)
		replied := make(chan struct{})
		go func() {
			defer close(replied)
			hs, err := noise.New(noise.Config{Pattern: noise.XXpsk3, Prologue: prologue(testApp, testNetwork, patternPair), Static: server.noise(), PSK: secret})
			if err != nil {
				return
			}
			first, err := remote.ReadInto(testCtx(t), nil)
			if err != nil || len(first) < headerSize {
				return
			}
			if _, err := hs.ReadMessage(first[headerSize:]); err != nil {
				return
			}
			reply, err := hs.WriteMessage(payload)
			if err != nil {
				return
			}
			_ = remote.Write(testCtx(t), reply)
			// Message 3 arrives only after a valid message 2.
			if third, err := remote.ReadInto(testCtx(t), nil); err == nil && len(third) > 0 && payload != nil {
				t.Error("dialer went on after a message 2 with a payload")
			}
			_ = remote.Close()
		}()
		_, _, err = pairHandshake(testCtx(t), testCtx(t), local, testApp, testNetwork, client, Signer{}, server.Public, secret, PairRequest{Kind: PairDevice, Name: "Phone"}, nil, time.Second)
		_ = local.Close()
		_ = remote.Close()
		<-replied
		if payload != nil && (err == nil || !strings.Contains(err.Error(), "payload in message 2")) {
			t.Fatalf("payload %q: %v", payload, err)
		}
	}
}

// Credentials from a pairing must hold, all of them, and admit this
// device in the role it asked for.
func TestCheckPairCredentials(t *testing.T) {
	device, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	other, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	r := networkRoster(t, testNetwork)
	grantTest(t, r, testSigner, Grant{Kind: GrantMember, Noise: device.Public, Name: "Phone", Expires: time.Now().Add(time.Hour)})
	grantTest(t, r, testSigner, Grant{Kind: GrantMember, Noise: other.Public, Name: "Other", Expires: time.Now().Add(time.Hour)})
	now := time.Now()
	good := r.Credentials(device.Public)
	if err := checkPairCredentials(testNetwork, good, device.Public, PairDevice, [32]byte{}, now); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		records [][]byte
		kind    PairKind
	}{
		"none":            {nil, PairDevice},
		"not a record":    {[][]byte{{1}}, PairDevice},
		"another device":  {r.Credentials(other.Public), PairDevice},
		"no chain":        {good[len(good)-1:], PairDevice},
		"too many":        {append(good, make([][]byte, 16)...), PairDevice},
		"owner asked for": {good, PairNode},
	} {
		if checkPairCredentials(testNetwork, c.records, device.Public, c.kind, [32]byte{}, now) == nil {
			t.Errorf("%s: credentials taken", name)
		}
	}
}

// pairDone ends the watch only once the ack is on its way; before, it is a
// message the dialer may not send.
func TestWatchPairingTakesDoneOnlyAfterAck(t *testing.T) {
	for _, ackFirst := range []bool{false, true} {
		a, b := net.Pipe()
		local, remote := newFramedStream(a), newFramedStream(b)
		acked := make(chan struct{})
		if ackFirst {
			close(acked)
		}
		go func() {
			_ = local.Write(testCtx(t), nil)
			_ = local.Write(testCtx(t), pairDone)
		}()
		err := watchPairing(testCtx(t), remote, time.Second, acked)
		_ = local.Close()
		_ = remote.Close()
		if (err == nil) != ackFirst {
			t.Fatalf("acked %v: %v", ackFirst, err)
		}
	}
}
