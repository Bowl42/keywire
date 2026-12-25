package keywire

import (
	"context"
	"errors"
	"time"

	"github.com/openvandra/keywire/go/internal/noise"
	"github.com/openvandra/keywire/go/internal/strictpb"
	"github.com/openvandra/keywire/go/internal/wirepb"
	"github.com/openvandra/keywire/go/observe"
	"google.golang.org/protobuf/proto"
)

const patternGuest byte = 5

func acceptDevice(ctx context.Context, path msgPath, cfg Config, msg []byte, pattern byte) (*noise.Handshake, Peer, error) {
	if pattern == patternGuest {
		return acceptGuest(ctx, path, cfg, msg)
	}
	return acceptIK(ctx, path, cfg, msg)
}

func acceptGuest(ctx context.Context, path msgPath, cfg Config, msg []byte) (*noise.Handshake, Peer, error) {
	if cfg.Guests == nil {
		return nil, Peer{}, handshakeError(ctx, observe.ClassRefused, errHandshake)
	}
	if cfg.guestPending != nil {
		select {
		case cfg.guestPending <- struct{}{}:
			defer func() { <-cfg.guestPending }()
		default:
			if cfg.Observer != nil {
				cfg.Observer.Event(ctx, observe.Event{Name: "keywire.limit", Attrs: []observe.Attr{observe.MS("limit", "GuestHandshakes")}})
			}
			return nil, Peer{}, ErrBusy
		}
	}
	if cfg.guestStarted != nil {
		cfg.guestStarted()
	}
	hs, err := noise.New(noise.Config{Pattern: noise.IK, Prologue: prologue(cfg.App, cfg.Network, patternGuest), Static: cfg.Keypair.noise()})
	if err != nil {
		return nil, Peer{}, err
	}
	payload, err := hs.ReadMessage(msg)
	if err != nil {
		return nil, Peer{}, handshakeError(ctx, observe.ClassProtocol, errHandshake)
	}
	var hello wirepb.GuestHello
	if strictpb.Unmarshal(payload, &hello) != nil {
		return nil, Peer{}, handshakeError(ctx, observe.ClassProtocol, errHandshake)
	}
	peer, err := admitGuest(cfg, &hello, Key(hs.RemoteStatic()), time.Now())
	if errors.Is(err, ErrShareEnded) {
		// Only the grantee, authenticated by this handshake, learns the
		// share ended; the connection closes after the reply.
		if err := guestReply(ctx, path, hs, &wirepb.GuestReply{ShareEnded: true}); err != nil {
			return nil, Peer{}, err
		}
		return nil, Peer{}, ErrShareEnded
	}
	if err != nil {
		if cfg.Observer != nil && errors.Is(err, ErrGuestNetworksFull) {
			cfg.Observer.Event(ctx, observe.Event{Name: "keywire.limit", Attrs: []observe.Attr{observe.MS("limit", "MaxGuestNetworks"), observe.S("peer", Key(hs.RemoteStatic()).String())}})
		}
		return nil, Peer{}, err
	}
	local := cfg.features()
	if err := guestReply(ctx, path, hs, &wirepb.GuestReply{Features: replyFeatures(local, hello.Features)}); err != nil {
		releaseGuest(cfg, peer)
		return nil, Peer{}, err
	}
	hs.Features = local & hello.Features
	return hs, peer, nil
}

func guestReply(ctx context.Context, path msgPath, hs *noise.Handshake, r *wirepb.GuestReply) error {
	payload, err := proto.Marshal(r)
	if err != nil {
		return err
	}
	reply, err := hs.WriteMessage(payload)
	if err != nil {
		return err
	}
	return path.Write(ctx, reply)
}

func dialGuestHandshake(ctx context.Context, path msgPath, cfg Config, network NetworkID, node Key, share *wirepb.Token) (*noise.Handshake, error) {
	payload, err := proto.Marshal(guestHello(cfg, share))
	if err != nil {
		return nil, err
	}
	hs, err := noise.New(noise.Config{Pattern: noise.IK, Initiator: true, Prologue: prologue(cfg.App, network, patternGuest), Static: cfg.Keypair.noise(), RemoteStatic: node[:]})
	if err != nil {
		return nil, err
	}
	first, err := hs.WriteMessage(payload)
	if err != nil {
		return nil, err
	}
	if err := path.Write(ctx, append([]byte{wireVersion, patternGuest}, first...)); err != nil {
		return nil, err
	}
	reply, err := path.ReadInto(ctx, nil)
	if err != nil {
		return nil, err
	}
	payload, err = hs.ReadMessage(reply)
	if err != nil {
		return nil, err
	}
	var r wirepb.GuestReply
	if err := strictpb.Unmarshal(payload, &r); err != nil {
		return nil, handshakeError(ctx, observe.ClassProtocol, errHandshake)
	}
	if r.ShareEnded {
		return nil, ErrShareEnded
	}
	stated := cfg.features()
	if r.Features != 0 && stated == 0 {
		return nil, handshakeError(ctx, observe.ClassProtocol, errHandshake)
	}
	hs.Features = stated & r.Features
	return hs, nil
}
