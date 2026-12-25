package keywire

import (
	"bytes"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/guest"
	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/proto"
)

func TestGuestTokensValid(t *testing.T) {
	f := newGuestFixture(t, time.Now())
	for _, kind := range []TokenKind{TokenInvite, TokenShare} {
		token, err := VerifyToken(encodeGuest(t, f.token(t, kind)), f.s.cfg.Network, f.now)
		if err != nil {
			t.Fatal(err)
		}
		if token.Kind != kind || token.NodeKey != f.s.cfg.Keypair.Public {
			t.Fatalf("wrong token: %+v", token)
		}
	}
}

func TestGuestTokensRefused(t *testing.T) {
	f := newGuestFixture(t, time.Now())
	for _, kind := range []TokenKind{TokenInvite, TokenShare} {
		cases := map[string]func(*wirepb.TokenPayload){
			"kind":            func(p *wirepb.TokenPayload) { p.Kind = 0 },
			"missing-node":    func(p *wirepb.TokenPayload) { p.NodeId = nil },
			"node-mismatch":   func(p *wirepb.TokenPayload) { p.NodeId = make([]byte, 16) },
			"short-node":      func(p *wirepb.TokenPayload) { p.NodeId = p.NodeId[:15] },
			"missing-share":   func(p *wirepb.TokenPayload) { p.ShareId = nil },
			"short-share":     func(p *wirepb.TokenPayload) { p.ShareId = p.ShareId[:15] },
			"missing-grant":   func(p *wirepb.TokenPayload) { p.Grant = nil },
			"large-grant":     func(p *wirepb.TokenPayload) { p.Grant = make([]byte, 4097) },
			"expired":         func(p *wirepb.TokenPayload) { p.ExpiresMs = f.now.UnixMilli() },
			"negative-expiry": func(p *wirepb.TokenPayload) { p.ExpiresMs = -1 },
		}
		if kind == TokenInvite {
			cases["anonymous"] = func(p *wirepb.TokenPayload) { p.Anonymous = true }
			cases["missing-expiry"] = func(p *wirepb.TokenPayload) { p.ExpiresMs = 0 }
			cases["missing-invite-key"] = func(p *wirepb.TokenPayload) { p.InviteKey = nil }
			cases["invalid-invite-key"] = func(p *wirepb.TokenPayload) { p.InviteKey = make([]byte, 32) }
			cases["forbidden-grantee"] = func(p *wirepb.TokenPayload) { p.Grantee = f.g.cfg.Network[:] }
		} else {
			cases["missing-grantee"] = func(p *wirepb.TokenPayload) { p.Grantee = nil }
			cases["short-grantee"] = func(p *wirepb.TokenPayload) { p.Grantee = make([]byte, 31) }
			cases["forbidden-invite-key"] = func(p *wirepb.TokenPayload) { p.InviteKey = f.private[32:] }
		}
		for name, mutate := range cases {
			t.Run(string(rune('0'+kind))+"/"+name, func(t *testing.T) {
				p := f.payload(kind)
				mutate(p)
				wire := rawGuestToken(t, f.s.cfg.Signer, f.s.cfg.Network, p, f.s.cfg.Roster.Credentials(f.s.cfg.Keypair.Public))
				if _, err := VerifyToken(encodeGuest(t, wire), f.s.cfg.Network, f.now); err == nil {
					t.Fatal("invalid token accepted")
				}
			})
		}
		// Every byte of every signed field, signer and signature is authenticated.
		base := f.token(t, kind)
		for i := range base.Envelope {
			wire := proto.Clone(base).(*wirepb.Token)
			wire.Envelope[i] ^= 1
			if _, err := VerifyToken(encodeGuest(t, wire), f.s.cfg.Network, f.now); err == nil {
				t.Fatalf("tamper at %d accepted", i)
			}
		}
	}
	for _, name := range []string{"oversized", "chain", "empty-chain", "member-signer", "foreign-signer", "wrong-network", "removed-owner", "malformed"} {
		t.Run(name, func(t *testing.T) {
			wire := f.token(t, TokenShare)
			network := f.s.cfg.Network
			switch name {
			case "oversized":
				wire.Envelope = make([]byte, 8193)
			case "chain":
				wire.Chain = make([][]byte, 17)
			case "empty-chain":
				wire.Chain = nil
			case "member-signer":
				wire = rawGuestToken(t, NewSigner([32]byte{77}), network, f.payload(TokenShare), wire.Chain)
			case "foreign-signer":
				wire = rawGuestToken(t, f.g.cfg.Signer, network, f.payload(TokenShare), f.g.cfg.Roster.Records())
			case "wrong-network":
				network = f.g.cfg.Network
			case "removed-owner":
				child := NewSigner([32]byte{78})
				kp := guestKey(79)
				node := NodeID{78}
				grantTest(t, f.s.cfg.Roster, f.s.cfg.Signer, Grant{Kind: GrantOwnerAdd, Signing: child.Public(), Noise: kp.Public, Node: node, Name: "Child"})
				p := f.payload(TokenShare)
				p.NodeId = node[:]
				wire = rawGuestToken(t, child, network, p, f.s.cfg.Roster.Credentials(kp.Public))
				grantTest(t, f.s.cfg.Roster, f.s.cfg.Signer, Grant{Kind: GrantOwnerRemove, Signing: child.Public()})
				wire.Chain = f.s.cfg.Roster.Records()
			case "malformed":
				wire.Envelope = []byte{1}
			}
			if _, err := VerifyToken(encodeGuest(t, wire), network, f.now); err == nil {
				t.Fatal("invalid token accepted")
			}
		})
	}
}

func TestGuestSignFacade(t *testing.T) {
	f := newGuestFixture(t, time.Now())
	id := [16]byte{1}
	for _, expiry := range []time.Time{{}, time.Now().Add(-time.Minute), time.Now().Add(25 * time.Hour)} {
		if _, err := f.s.SignInvite(id, ed25519.PublicKey(f.private[32:]), []byte("grant"), expiry); err == nil {
			t.Fatal("invalid invite lifetime")
		}
	}
	invite, err := f.s.SignInvite(id, ed25519.PublicKey(f.private[32:]), []byte("grant"), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyToken(invite, f.s.cfg.Network, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, expiry := range []time.Time{{}, time.Now().Add(time.Hour)} {
		share, err := f.s.SignShare(id, Grantee{ID: [32]byte(f.g.cfg.Network)}, []byte("grant"), expiry)
		if err != nil {
			t.Fatal(err)
		}
		got, err := VerifyToken(share, f.s.cfg.Network, time.Now())
		if err != nil || got.Expires.IsZero() != expiry.IsZero() {
			t.Fatal(got, err)
		}
	}
	if _, err := f.g.SignShare(id, Grantee{ID: [32]byte(f.s.cfg.Network)}, []byte("grant"), time.Time{}); err == nil {
		t.Fatal("member signed token")
	}
}

func TestGuestTokenSignedEncodingRefusals(t *testing.T) {
	f := newGuestFixture(t, time.Now())
	base := f.token(t, TokenShare)
	payload := base.Envelope[97:]
	for name, b := range map[string][]byte{
		"unknown":                    append(bytes.Clone(payload), 0x48, 1),
		"anonymous-false":            append(bytes.Clone(payload), 0x40, 0),
		"anonymous-nonbool":          append(bytes.Clone(payload), 0x40, 2),
		"anonymous-duplicate":        append(bytes.Clone(payload), 0x40, 1, 0x40, 1),
		"anonymous-nonminimal":       append(bytes.Clone(payload), 0x40, 0x81, 0),
		"duplicate":                  append(bytes.Clone(payload), 0x08, 2),
		"nonminimal-tag":             append([]byte{0x88, 0}, payload[1:]...),
		"overflow-kind":              append([]byte{8, 0x82, 0x80, 0x80, 0x80, 0x10}, payload[2:]...),
		"nonminimal-varint":          append([]byte{8, 0x82, 0}, payload[2:]...),
		"truncated":                  append(bytes.Clone(payload), 0x80),
		"wrong-wire":                 append([]byte{10, 1, 2}, payload[2:]...),
		"explicit-forbidden-default": append(append(bytes.Clone(payload[:20]), 0x22, 0), payload[20:]...),
	} {
		t.Run(name, func(t *testing.T) {
			signature, err := roster.SignBytes(f.s.cfg.Signer.private, guest.Message([32]byte(f.s.cfg.Network), b))
			if err != nil {
				t.Fatal(err)
			}
			wire := proto.Clone(base).(*wirepb.Token)
			wire.Envelope = append(bytes.Clone(base.Envelope[:33]), signature...)
			wire.Envelope = append(wire.Envelope, b...)
			if _, err := VerifyToken(encodeGuest(t, wire), f.s.cfg.Network, f.now); err == nil {
				t.Fatal("ambiguous signed payload accepted")
			}
		})
	}
	// A verifier, not only the signer, holds an invite to a day of life.
	p := f.payload(TokenInvite)
	p.ExpiresMs = f.now.Add(48 * time.Hour).UnixMilli()
	wire := rawGuestToken(t, f.s.cfg.Signer, f.s.cfg.Network, p, base.Chain)
	if _, err := VerifyToken(encodeGuest(t, wire), f.s.cfg.Network, f.now); err == nil {
		t.Fatal("invite of two days accepted")
	}
}
