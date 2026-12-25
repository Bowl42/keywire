package keywire

import (
	"net"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/noise"
	"github.com/openvandra/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/proto"
)

func TestRelayRejectsUnadmittedAndExpired(t *testing.T) {
	for _, kind := range []string{"unknown", "expired", "too-many-records", "malformed", "knock"} {
		t.Run(kind, func(t *testing.T) {
			f := newForwardFixture(t, nil)
			r := relayTestServer(t, RelayConfig{})
			a, b := net.Pipe()
			local, remote := newFramedStream(a), newFramedStream(b)
			defer func() { _ = local.Close(); _ = remote.Close() }()
			result := make(chan error, 1)
			go func() { _, _, _, err := handshakeAsDialed(testCtx(t), r, remote); _ = remote.Close(); result <- err }()
			kp := f.client.kp
			records := f.client.net.cfg.Roster.Records()
			if kind == "unknown" {
				kp, _ = GenerateKeypair()
			}
			if kind == "expired" {
				// A fresh roster has no later grant to override this expired credential.
				expired := networkRoster(t, testNetwork)
				grantTest(t, expired, testSigner, Grant{Kind: GrantMember, Noise: kp.Public, Name: "Expired", Expires: time.Now().Add(-time.Minute)})
				records = expired.Records()
			}
			hs, err := noise.New(noise.Config{Pattern: noise.XX, Initiator: true, Prologue: relayPrologue(testNetwork, patternRelay), Static: kp.noise()})
			if err != nil {
				t.Fatal(err)
			}
			first, err := hs.WriteMessage(nil)
			if err != nil {
				t.Fatal(err)
			}
			header := append([]byte{wireVersion, patternRelay}, testNetwork[:]...)
			if err := local.Write(testCtx(t), append(header, first...)); err != nil {
				t.Fatal(err)
			}
			second, err := local.ReadInto(testCtx(t), nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := hs.ReadMessage(second); err != nil {
				t.Fatal(err)
			}
			if kind == "too-many-records" {
				records = make([][]byte, 17)
			}
			// A member proves itself with records alone.
			hello := &wirepb.RelayHello{Records: records, Knock: kind == "knock"}
			payload, err := proto.Marshal(hello)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "malformed" {
				payload = []byte{0xff}
			}
			third, err := hs.WriteMessage(payload)
			if err != nil {
				t.Fatal(err)
			}
			if err := local.Write(testCtx(t), third); err != nil {
				t.Fatal(err)
			}
			if _, err := local.ReadInto(testCtx(t), nil); err == nil {
				t.Fatal("unadmitted dialer got a reply")
			}
			if err := <-result; err == nil {
				t.Fatal("invalid credentials admitted")
			}
		})
	}
}

func TestRelayAllowListAndPattern(t *testing.T) {
	for _, kind := range []string{"network", "pattern", "version", "short"} {
		t.Run(kind, func(t *testing.T) {
			r := relayTestServer(t, RelayConfig{Networks: []NetworkID{{55}}})
			a, b := net.Pipe()
			local, remote := newFramedStream(a), newFramedStream(b)
			defer func() { _ = local.Close(); _ = remote.Close() }()
			result := make(chan error, 1)
			go func() { _, _, _, err := handshakeAsDialed(testCtx(t), r, remote); _ = remote.Close(); result <- err }()
			first := append([]byte{wireVersion, patternRelay}, testNetwork[:]...)
			switch kind {
			case "pattern":
				first[1] = patternIK
			case "version":
				first[0] = 2
			case "short":
				first = first[:3]
			}
			if err := local.Write(testCtx(t), first); err != nil {
				t.Fatal(err)
			}
			if _, err := local.ReadInto(testCtx(t), nil); err == nil {
				t.Fatal("refused first message got reply")
			}
			if err := <-result; err == nil {
				t.Fatal("unexpected admission")
			}
		})
	}
}

func TestRelaySessionLimits(t *testing.T) {
	for _, cfg := range []RelayConfig{{Sessions: 1}, {SessionsPerNetwork: 1}} {
		r := relayTestServer(t, cfg)
		f := newForwardFixture(t, nil)
		relayTestConnect(t, r, f.b.net)
		a, b := net.Pipe()
		local, remote := newFramedStream(a), newFramedStream(b)
		result := make(chan *relaySession, 1)
		go func() {
			hs, id, peer, err := handshakeAsDialed(testCtx(t), r, remote)
			if err != nil {
				result <- nil
				return
			}
			result <- r.attach(remote, hs, id, peer)
		}()
		if _, err := dialRelayHandshake(testCtx(t), local, f.client.net.cfg); err != nil {
			t.Fatal(err)
		}
		if s := <-result; s != nil {
			t.Fatal("session limit ignored")
		}
		if _, err := local.ReadInto(testCtx(t), nil); err == nil {
			t.Fatal("limited session stayed open")
		}
		_ = local.Close()
		_ = remote.Close()
	}
}
