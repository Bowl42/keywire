package keywire

import (
	"crypto/ed25519"
	"time"

	"github.com/openvandra/keywire/go/internal/guest"
	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/strictpb"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

// TokenKind is the kind of token a Node signs for guests.
type TokenKind uint8

const (
	// TokenInvite lets whoever holds the invite key redeem it once for a
	// share (Conn.AcceptInvite).
	TokenInvite TokenKind = 1
	// TokenShare lets its grantee in as a guest.
	TokenShare TokenKind = 2
)

// Token is a verified share or invite token.
type Token struct {
	// Kind is the token's kind.
	Kind TokenKind
	// Network is the Network whose Node signed it.
	Network NetworkID
	// Node is the Node that signed it, which serves the guest.
	Node NodeID
	// NodeKey is that Node's static key, which the guest dials.
	NodeKey Key
	// Expires is when it ends; zero for a share that does not.
	Expires time.Time
	// InviteKey is an invite's public key, nil for a share.
	InviteKey ed25519.PublicKey
	// Share is the share id, which the Node's application knows it by.
	Share [16]byte
	// Grantee is whom a share is for, zero for an invite.
	Grantee Grantee
	// Grant is what the application put in it: 1 to 4096 bytes.
	Grant []byte
}

// MaxInviteLifetime bounds how long an invite lasts from when it is signed.
const MaxInviteLifetime = 24 * time.Hour

// VerifyToken checks that token is a share or invite an owner Node of
// network signed, unexpired at now, and returns what it says; it fails
// with ErrInvalidToken, or the roster's error for its chain.
// Omit ds to use the default domain, or pass the issuer's Domain.
func VerifyToken(token []byte, network NetworkID, now time.Time, ds ...Domain) (Token, error) {
	var wire wirepb.Token
	if len(token) > guest.MaxToken || strictpb.Unmarshal(token, &wire) != nil {
		return Token{}, guest.ErrToken
	}
	return verifyToken(&wire, network, now, ds...)
}

func verifyToken(wire *wirepb.Token, network NetworkID, now time.Time, ds ...Domain) (Token, error) {
	if wire == nil || len(wire.Envelope) < 98 || len(wire.Envelope) > guest.MaxEnvelope || wire.Envelope[0] != roster.Version {
		return Token{}, guest.ErrToken
	}
	env := wire.Envelope
	signer := [32]byte(env[1:33])
	if !roster.VerifyBytes(signer, env[33:97], guest.Message([32]byte(network), env[97:], ds...)) {
		return Token{}, guest.ErrToken
	}
	p, err := guest.Payload(env[97:])
	if err != nil || p.ExpiresMs != 0 && p.ExpiresMs <= now.UnixMilli() {
		return Token{}, guest.ErrToken
	}
	// An invite lives at most MaxInviteLifetime, give or take the clocks.
	if p.Kind == wirepb.TokenKind_TOKEN_KIND_INVITE && p.ExpiresMs > now.Add(MaxInviteLifetime+roster.MemberGrace).UnixMilli() {
		return Token{}, guest.ErrToken
	}
	state, err := freshRoster(network, wire.Chain, now, ds...)
	if err != nil {
		return Token{}, err
	}
	for _, owner := range state.Owners() {
		if owner.SigningKey != signer || owner.Conflict || owner.NodeID != [16]byte(p.NodeId) {
			continue
		}
		t := Token{Kind: TokenKind(p.Kind), Network: network, Node: NodeID(p.NodeId), NodeKey: Key(owner.NoiseKey),
			InviteKey: p.InviteKey, Share: [16]byte(p.ShareId), Grant: p.Grant}
		if p.ExpiresMs != 0 {
			t.Expires = time.UnixMilli(p.ExpiresMs)
		}
		if len(p.Grantee) != 0 {
			t.Grantee = Grantee{ID: [32]byte(p.Grantee), Anonymous: p.Anonymous}
		}
		return t, nil
	}
	return Token{}, guest.ErrToken
}
