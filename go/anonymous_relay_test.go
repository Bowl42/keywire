package keywire

import (
	"bytes"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/wirepb"
)

func TestAnonymousRelayAdmissionAndTarget(t *testing.T) {
	for _, mode := range []string{"share", "invite", "wrong-invite-key", "wrong-static-binding", "wrong-session-binding", "records", "wrong-share-key", "network-token"} {
		t.Run(mode, func(t *testing.T) {
			f := newGuestFixture(t, time.Now())
			cfg := anonymousConfig(guestKey(80))
			r := relayTestServer(t, RelayConfig{GuestSessionsPerGrantee: 1})
			_, _ = relayTestConnect(t, r, f.s)
			build := func(binding []byte) *wirepb.RelayHello {
				h := &wirepb.RelayHello{Guest: guestHello(cfg, anonymousShare(t, f, cfg.Keypair.Public))}
				switch mode {
				case "invite", "wrong-invite-key", "wrong-static-binding", "wrong-session-binding":
					h.Guest.Share = nil
					h.Invite = f.token(t, TokenInvite)
					private := f.private
					id := guestGrantee(cfg).ID
					if mode == "wrong-invite-key" {
						private = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
					}
					if mode == "wrong-static-binding" {
						id = [32]byte(guestKey(81).Public)
					}
					if mode == "wrong-session-binding" {
						binding = []byte("another handshake")
					}
					h.InviteSignature = ed25519.Sign(private, inviteMessage("keywire invite relay v1", binding, id))
				case "records":
					h.Guest.Records = f.g.cfg.Roster.Records()
				case "wrong-share-key":
					h.Guest.Share = anonymousShare(t, f, guestKey(81).Public)
				case "network-token":
					h.Guest.Share = f.token(t, TokenShare)
				}
				return h
			}
			via, session, err := guestRelayConnect(t, r, f, build, cfg)
			allowed := mode == "share" || mode == "invite"
			if (err == nil) != allowed {
				t.Fatalf("allowed=%v err=%v", allowed, err)
			}
			if !allowed {
				return
			}
			if !session.conn.Peer().Guest.Anonymous {
				t.Fatal("missing anonymous identity")
			}
			node, _ := f.s.cfg.Roster.NodeOf(f.s.cfg.Keypair.Public)
			if status := relayStatus(t, via, node); status != wirepb.ForwardStatus_FORWARD_STATUS_OK {
				t.Fatal(status)
			}
			if status := relayStatus(t, via, NodeID{99}); status != wirepb.ForwardStatus_FORWARD_STATUS_REFUSED {
				t.Fatal(status)
			}
			if _, _, err := guestRelayConnect(t, r, f, build, cfg); err == nil {
				t.Fatal("same key exceeded connection bound")
			}
			// Anonymous guests count together, whatever key each drew.
			other := anonymousConfig(guestKey(81))
			if _, _, err := guestRelayConnect(t, r, f, func([]byte) *wirepb.RelayHello {
				return &wirepb.RelayHello{Guest: guestHello(other, anonymousShare(t, f, other.Keypair.Public))}
			}, other); err == nil {
				t.Fatal("a fresh anonymous key passed the anonymous guests' bound")
			}
		})
	}
}

func TestAnonymousConnectionsBoundAndRevoke(t *testing.T) {
	f := newGuestFixture(t, time.Now())
	f.s.cfg.Limits.GuestConnsPerNetwork = 1
	cfg := anonymousConfig(guestKey(80))
	share := anonymousShare(t, f, cfg.Keypair.Public)
	c, server, err := guestConnect(t, f, share, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := guestConnect(t, f, share, cfg); err == nil {
		t.Fatal("same key exceeded connection bound")
	}
	other := anonymousConfig(guestKey(81))
	_, live, err := guestConnect(t, f, anonymousShare(t, f, other.Keypair.Public), other)
	if err != nil {
		t.Fatalf("different key counted as same guest: %v", err)
	}
	f.s.CloseGuests(server.Peer().Guest.Share)
	for _, conn := range []*Conn{c, server, live} {
		select {
		case <-conn.Done():
		case <-testCtx(t).Done():
			t.Fatal("anonymous guest survived revocation")
		}
	}
}
