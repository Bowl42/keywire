package keywire

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/proto"
)

func anonymousConfig(key Keypair) Config {
	return Config{App: testApp, Keypair: key, Limits: DefaultLimits()}
}

func anonymousShare(t *testing.T, f *guestFixture, key Key) *wirepb.Token {
	t.Helper()
	b, err := f.s.SignShare([16]byte{1}, Grantee{ID: [32]byte(key), Anonymous: true}, []byte("grant"), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	var wire wirepb.Token
	if err := proto.Unmarshal(b, &wire); err != nil {
		t.Fatal(err)
	}
	return &wire
}

func TestAnonymousAdmission(t *testing.T) {
	f := newGuestFixture(t, time.Now())
	key := guestKey(80)
	share := anonymousShare(t, f, key.Public)
	networkToken, err := f.s.SignShare([16]byte{1}, Grantee{ID: [32]byte(key.Public)}, []byte("grant"), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	var networkWire wirepb.Token
	if err := proto.Unmarshal(networkToken, &networkWire); err != nil {
		t.Fatal(err)
	}
	anonymousNetwork := anonymousShare(t, f, Key(f.g.cfg.Network))
	for _, tc := range []struct {
		name    string
		hello   *wirepb.GuestHello
		key     Keypair
		allowed bool
	}{
		{"matching-key", &wirepb.GuestHello{Share: share}, key, true},
		{"another-key", &wirepb.GuestHello{Share: share}, guestKey(81), false},
		{"network-token", &wirepb.GuestHello{Share: &networkWire}, key, false},
		{"network-hello", &wirepb.GuestHello{Network: f.g.cfg.Network[:], Records: f.g.cfg.Roster.Credentials(f.g.cfg.Keypair.Public), Share: anonymousNetwork}, f.g.cfg.Keypair, false},
		{"records-without-network", &wirepb.GuestHello{Records: f.g.cfg.Roster.Records(), Share: share}, key, false},
		{"invite-only", &wirepb.GuestHello{}, key, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer, err := runGuestHello(t, f, tc.hello, tc.key)
			if (err == nil) != tc.allowed {
				t.Fatalf("allowed=%v peer=%+v err=%v", tc.allowed, peer, err)
			}
			if err == nil && (!peer.Guest.Anonymous || peer.Guest.Network != (NetworkID{}) || peer.Grantee() != (Grantee{ID: [32]byte(key.Public), Anonymous: true})) {
				t.Fatalf("identity: %+v", peer)
			}
		})
	}
	// Once the share ended, its grantee is told so; another key presenting
	// the token learns nothing.
	f.app.admit = func([16]byte, Grantee) ([]byte, time.Time, bool) { return nil, time.Time{}, false }
	if _, err := runGuestHello(t, f, &wirepb.GuestHello{Share: share}, key); !errors.Is(err, ErrShareEnded) {
		t.Fatal("ended share not refused as ended:", err)
	}
	if _, err := runGuestHello(t, f, &wirepb.GuestHello{Share: share}, guestKey(81)); err == nil || errors.Is(err, ErrShareEnded) {
		t.Fatal("ended share answered to another key:", err)
	}
	f.app.admit = nil
	c, _, err := guestConnect(t, f, nil, anonymousConfig(key))
	if err != nil {
		t.Fatal(err)
	}
	for _, service := range []byte{0, 1, 2, 3} {
		requireGuestReset(t, c, service)
	}
}

func TestAnonymousInviteIdentityAndData(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		data                  []byte
		network, wrongBinding bool
		allowed               bool
	}{
		{name: "anonymous", data: []byte("data"), allowed: true},
		{name: "no-data", allowed: true},
		{name: "max-data", data: bytes.Repeat([]byte{1}, MaxInviteData), allowed: true},
		{name: "long-data", data: make([]byte, MaxInviteData+1)},
		{name: "network", data: []byte("data"), network: true, allowed: true},
		{name: "network-max-data", data: bytes.Repeat([]byte{2}, MaxInviteData), network: true, allowed: true},
		{name: "network-long-data", data: make([]byte, MaxInviteData+1), network: true},
		{name: "wrong-binding", data: []byte("data"), wrongBinding: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGuestFixture(t, time.Now())
			cfg := anonymousConfig(guestKey(80))
			if tc.network {
				cfg = f.g.cfg
			}
			c, server, err := guestConnect(t, f, nil, cfg)
			if err != nil {
				t.Fatal(err)
			}
			f.app.accept = func(_ context.Context, r AcceptRequest) ([]byte, error) {
				if r.Grantee != guestGrantee(cfg) || !bytes.Equal(r.Data, tc.data) {
					t.Errorf("request: %+v", r)
				}
				return f.s.SignShare(r.Share, r.Grantee, r.Grant, time.Time{})
			}
			wire := f.token(t, TokenInvite)
			id := guestGrantee(cfg).ID
			if tc.wrongBinding {
				id = [32]byte(f.g.cfg.Network)
			}
			q := &wirepb.InviteAccept{Invite: wire, Data: tc.data, Signature: ed25519.Sign(f.private, inviteMessage("keywire invite v1", c.hash, id))}
			_, err = f.s.acceptInvite(testCtx(t), server, q)
			if (err == nil) != tc.allowed {
				t.Fatalf("allowed=%v err=%v", tc.allowed, err)
			}
		})
	}
}

func TestAnonymousInviteHelper(t *testing.T) {
	f := newGuestFixture(t, time.Now())
	key := guestKey(80)
	var first []byte
	var grantee Grantee
	f.app.accept = func(_ context.Context, r AcceptRequest) ([]byte, error) {
		if first != nil {
			if r.Grantee != grantee {
				return nil, ErrRefused
			}
			return first, nil
		}
		grantee = r.Grantee
		var err error
		first, err = f.s.SignShare(r.Share, r.Grantee, r.Grant, time.Time{})
		return first, err
	}
	invite := encodeGuest(t, f.token(t, TokenInvite))
	for i, kp := range []Keypair{key, key, guestKey(81)} {
		c, _, err := guestConnect(t, f, nil, anonymousConfig(kp))
		if err != nil {
			t.Fatal(err)
		}
		share, err := c.AcceptInvite(testCtx(t), invite, f.private, nil, nil)
		if i == 2 {
			if err == nil {
				t.Fatal("second key redeemed invite")
			}
			continue
		}
		if err != nil || !bytes.Equal(share, first) {
			t.Fatalf("redemption: %v", err)
		}
		token, err := VerifyToken(share, f.s.cfg.Network, time.Now())
		if err != nil || token.Grantee != (Grantee{ID: [32]byte(key.Public), Anonymous: true}) {
			t.Fatalf("share: %+v %v", token, err)
		}
	}
}
