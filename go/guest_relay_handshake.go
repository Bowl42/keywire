package keywire

import (
	"context"
	"crypto/ed25519"

	"github.com/openvandra/keywire/go/internal/noise"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

func dialGuestRelayHandshake(ctx context.Context, path msgPath, cfg Config, network NetworkID, token *wirepb.Token, private ed25519.PrivateKey) (*noise.Handshake, error) {
	return dialRelayHello(ctx, path, cfg, network, func(binding []byte) *wirepb.RelayHello {
		hello := &wirepb.RelayHello{Guest: guestHello(cfg, nil)}
		if len(private) != 0 {
			hello.Invite = token
			hello.InviteSignature = ed25519.Sign(private, inviteMessage(cfg.Domain.String()+" invite relay v1", binding, guestGrantee(cfg).ID))
		} else {
			hello.Guest.Share = token
		}
		return hello
	})
}
