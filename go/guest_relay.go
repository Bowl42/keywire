package keywire

import (
	"time"

	"github.com/openvandra/keywire/go/internal/domain"
	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

func relayGuest(hello *wirepb.RelayHello, network NetworkID, key Key, binding []byte, now time.Time, ds ...Domain) (Peer, error) {
	if len(hello.Records) != 0 || hello.Knock {
		return Peer{}, errHandshake
	}
	peer, err := guestIdentity(hello.Guest, network, key, now, ds...)
	if err != nil {
		return Peer{}, err
	}
	wire := hello.Guest.Share
	if wire != nil {
		if hello.Invite != nil || len(hello.InviteSignature) != 0 {
			return Peer{}, errHandshake
		}
	} else {
		wire = hello.Invite
	}
	token, err := verifyToken(wire, network, now, ds...)
	if err != nil {
		return Peer{}, errHandshake
	}
	if hello.Guest.Share != nil {
		if token.Kind != TokenShare || token.Grantee != peer.Grantee() {
			return Peer{}, errHandshake
		}
		peer.Guest.Share, peer.Guest.shared = token.Share, true
	} else if token.Kind != TokenInvite || !roster.VerifyBytes([32]byte(token.InviteKey), hello.InviteSignature, inviteMessage(domain.Choose(ds).String()+" invite relay v1", binding, peer.Grantee().ID)) {
		return Peer{}, errHandshake
	}
	peer.Guest.node = token.Node
	peer.Guest.Expires = sooner(peer.Guest.Expires, token.Expires)
	return peer, nil
}
