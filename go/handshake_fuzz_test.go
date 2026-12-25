package keywire

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/internal/noise"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

// fuzzPipe is a framed stream between two ends, closed when the test ends.
func fuzzPipe(t *testing.T) (msgPath, msgPath) {
	a, b := net.Pipe()
	local, remote := newFramedStream(a), newFramedStream(b)
	t.Cleanup(func() { _ = local.Close(); _ = remote.Close() })
	return local, remote
}

// fuzzCtx bounds one input's handshake.
func fuzzCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// A device's handshake payload, which a stranger chooses and encrypts
// properly, admits it only with records that admit its key, and never
// takes the acceptor down.
func FuzzAcceptCredentials(f *testing.F) {
	client := mustKeypair(f, [32]byte{7})
	server := mustKeypair(f, [32]byte{8})
	owner := networkRoster(f, testNetwork)
	admitKey(f, owner, client.Public)
	valid, _ := proto.Marshal(&wirepb.Credentials{Records: owner.Credentials(client.Public)})
	f.Add(valid)
	f.Add([]byte{})
	f.Add([]byte{0x0a, 0x00})
	f.Fuzz(func(t *testing.T, payload []byte) {
		cfg := Config{App: testApp, Network: testNetwork, Keypair: server, Roster: networkRoster(t, testNetwork), Limits: DefaultLimits()}
		local, remote := fuzzPipe(t)
		ctx := fuzzCtx(t)
		type accepted struct {
			peer Peer
			err  error
		}
		result := make(chan accepted, 1)
		go func() {
			_, peer, err := acceptHandshake(ctx, ctx, remote, cfg, false)
			if err != nil {
				_ = remote.Close()
			}
			result <- accepted{peer, err}
		}()
		_, dialErr := dialIK(ctx, local, testApp, testNetwork, client, server.Public, payload, 0)
		got := <-result
		if got.err == nil {
			if dialErr != nil || got.peer.Key != client.Public || got.peer.Role != RoleMember {
				t.Fatalf("admitted %+v, dialer saw %v", got.peer, dialErr)
			}
			if cfg.Roster.peer(client.Public).Role != RoleMember {
				t.Fatal("admitted a device its roster does not")
			}
		}
	})
}

// A relay takes any RelayHello a stranger encrypts properly without
// failing, and admits it only in a role the hello's records give its key.
func FuzzRelayHello(f *testing.F) {
	client := mustKeypair(f, [32]byte{9})
	owner := networkRoster(f, testNetwork)
	admitKey(f, owner, client.Public)
	for _, hello := range []*wirepb.RelayHello{
		{Records: owner.Credentials(client.Public)},
		{PairNode: make([]byte, 16), Knock: true},
		{Guest: &wirepb.GuestHello{}},
	} {
		b, _ := proto.Marshal(hello)
		f.Add(b)
	}
	r := relayTestServer(f, RelayConfig{})
	f.Fuzz(func(t *testing.T, payload []byte) {
		local, remote := fuzzPipe(t)
		ctx := fuzzCtx(t)
		type admitted struct {
			peer Peer
			err  error
		}
		result := make(chan admitted, 1)
		go func() {
			_, _, peer, err := handshakeAsDialed(ctx, r, remote)
			if err != nil {
				_ = remote.Close()
			}
			result <- admitted{peer, err}
		}()
		if err := relayHelloRaw(ctx, local, client, testNetwork, payload); err != nil {
			t.Fatal(err)
		}
		got := <-result
		if got.err != nil {
			return
		}
		if got.peer.Key != client.Public {
			t.Fatalf("admitted %+v for another key", got.peer)
		}
		var hello wirepb.RelayHello
		_ = proto.Unmarshal(payload, &hello)
		switch {
		case len(hello.PairNode) != 0 || hello.Guest != nil:
			if got.peer.Role != RoleGuest {
				t.Fatalf("a pairing or guest hello admitted as %+v", got.peer)
			}
		case got.peer.Role != RoleMember:
			t.Fatalf("records for a member admitted as %+v", got.peer)
		}
	})
}

// relayHelloRaw dials a relay's handshake with payload, whatever it is, as
// the RelayHello.
func relayHelloRaw(ctx context.Context, path msgPath, kp Keypair, network NetworkID, payload []byte) error {
	hs, err := noise.New(noise.Config{Pattern: noise.XX, Initiator: true, Prologue: relayPrologue(network, patternRelay), Static: kp.noise()})
	if err != nil {
		return err
	}
	first, err := hs.WriteMessage(nil)
	if err != nil {
		return err
	}
	header := append([]byte{wireVersion, patternRelay}, network[:]...)
	if err := path.Write(ctx, append(header, first...)); err != nil {
		return nil
	}
	second, err := path.ReadInto(ctx, nil)
	if err != nil {
		return nil
	}
	if _, err := hs.ReadMessage(second); err != nil {
		return err
	}
	third, err := hs.WriteMessage(payload)
	if err != nil {
		return err
	}
	_ = path.Write(ctx, third)
	return nil
}

// mustKeypair is the keypair drawn from seed, the same in every run so that
// the corpus stays meaningful.
func mustKeypair(t testing.TB, seed [32]byte) Keypair {
	t.Helper()
	k, err := noise.GenerateKeypair(bytes.NewReader(seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	var kp Keypair
	copy(kp.Private[:], k.Private)
	copy(kp.Public[:], k.Public)
	return kp
}
