package keywire

import (
	"crypto/ed25519"
	"time"

	"github.com/openvandra/keywire/go/internal/guest"
	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/proto"
)

// SignInvite signs an invite, which whoever holds the private half of
// inviteKey redeems once (Guests.Accept decides) for a share with shareID.
// grant is the application's, 1 to 4096 bytes; expires is after now and at
// most MaxInviteLifetime from now. This device must be an owner Node with
// Config.Signer; ErrInvalidToken says it is not, or the arguments are out
// of bounds.
func (n *Network) SignInvite(shareID [16]byte, inviteKey ed25519.PublicKey, grant []byte, expires time.Time) ([]byte, error) {
	now := time.Now()
	if len(inviteKey) != ed25519.PublicKeySize || !expires.After(now) || expires.After(now.Add(MaxInviteLifetime)) {
		return nil, guest.ErrToken
	}
	return n.signToken(&wirepb.TokenPayload{Kind: wirepb.TokenKind_TOKEN_KIND_INVITE, ShareId: shareID[:], InviteKey: inviteKey, Grant: grant, ExpiresMs: expires.UnixMilli()})
}

// SignShare signs a share, which lets grantee in as a guest of this Node
// while Guests.Admit admits shareID. grant is the application's, 1 to 4096
// bytes; expires is after now, or zero for no end. As with SignInvite,
// this device must be an owner Node with Config.Signer.
func (n *Network) SignShare(shareID [16]byte, grantee Grantee, grant []byte, expires time.Time) ([]byte, error) {
	p := &wirepb.TokenPayload{Kind: wirepb.TokenKind_TOKEN_KIND_SHARE, ShareId: shareID[:], Grantee: grantee.ID[:], Anonymous: grantee.Anonymous, Grant: grant}
	if !expires.IsZero() {
		if !expires.After(time.Now()) {
			return nil, guest.ErrToken
		}
		p.ExpiresMs = expires.UnixMilli()
	}
	return n.signToken(p)
}

func (n *Network) signToken(p *wirepb.TokenPayload) ([]byte, error) {
	if len(p.Grant) == 0 || len(p.Grant) > 4096 {
		return nil, guest.ErrToken
	}
	node, ok := n.cfg.Roster.NodeOf(n.cfg.Keypair.Public)
	owner, ownerOK := n.cfg.Roster.Owner(node)
	if !ok || !ownerOK || owner.SigningKey != n.cfg.Signer.Public() {
		return nil, guest.ErrToken
	}
	p.NodeId = node[:]
	payload, err := proto.Marshal(p)
	if err != nil {
		return nil, err
	}
	if _, err := guest.Payload(payload); err != nil {
		return nil, err
	}
	sig, err := roster.SignBytes(n.cfg.Signer.private, guest.Message([32]byte(n.cfg.Network), payload, n.cfg.Domain))
	if err != nil {
		return nil, err
	}
	pub := n.cfg.Signer.Public()
	env := append([]byte{roster.Version}, pub[:]...)
	env = append(env, sig...)
	env = append(env, payload...)
	wire := &wirepb.Token{Envelope: env, Chain: n.cfg.Roster.Credentials(n.cfg.Keypair.Public)}
	if _, err := verifyToken(wire, n.cfg.Network, time.Now(), n.cfg.Domain); err != nil {
		return nil, err
	}
	return proto.Marshal(wire)
}
