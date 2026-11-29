package keywire

import (
	"testing"
	"time"
)

func TestGuestConnectionLimits(t *testing.T) {
	for _, name := range []string{"total", "network"} {
		t.Run(name, func(t *testing.T) {
			f := newGuestFixture(t, time.Now())
			if name == "total" {
				f.s.cfg.Limits.GuestConns = 1
			} else {
				f.s.cfg.Limits.GuestConnsPerNetwork = 1
			}
			_, first, err := guestConnect(t, f, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := guestConnect(t, f, nil); err == nil {
				t.Fatal("connection limit ignored")
			}
			otherFixture := newGuestFixture(t, f.now, 50)
			other := *f
			other.g = otherFixture.g
			_, _, otherErr := guestConnect(t, &other, nil)
			if (otherErr == nil) != (name == "network") {
				t.Fatalf("other Network: %v", otherErr)
			}
			select {
			case <-first.Done():
				t.Fatal("first guest closed")
			default:
			}
			_ = first.Close()
			if _, _, err := guestConnect(t, f, nil); err != nil {
				t.Fatal("slot not released", err)
			}
		})
	}
	for _, l := range []Limits{{GuestConns: -1}, {GuestConnsPerNetwork: -1}, {GuestHandshakes: -1}} {
		if err := l.normalize(); err == nil {
			t.Fatal("negative limit accepted")
		}
	}
}

func TestGuestCloseAndExpiry(t *testing.T) {
	f := newGuestFixture(t, time.Now())
	firstToken := f.token(t, TokenShare)
	_, first, err := guestConnect(t, f, firstToken)
	if err != nil {
		t.Fatal(err)
	}
	_, same, err := guestConnect(t, f, firstToken)
	if err != nil {
		t.Fatal(err)
	}
	p := f.payload(TokenShare)
	p.ShareId = []byte("different-share!")
	secondToken := rawGuestToken(t, f.s.cfg.Signer, f.s.cfg.Network, p, firstToken.Chain)
	_, second, err := guestConnect(t, f, secondToken)
	if err != nil {
		t.Fatal(err)
	}
	_, inviteOnly, err := guestConnect(t, f, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.s.CloseGuests(first.Peer().Guest.Share)
	waitForwardClosed(t, first)
	waitForwardClosed(t, same)
	for _, c := range []*Conn{second, inviteOnly} {
		select {
		case <-c.Done():
			t.Fatal("unrelated guest closed")
		default:
		}
	}

	f.app.admit = func([16]byte, Grantee) ([]byte, time.Time, bool) {
		return []byte("grant"), time.Now().Add(100 * time.Millisecond), true
	}
	_, expiring, err := guestConnect(t, f, secondToken)
	if err != nil {
		t.Fatal(err)
	}
	waitForwardClosed(t, expiring)
}

func TestGuestRevokedDuringAdmission(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		t.Run(map[bool]string{false: "admitted", true: "revoked"}[revoke], func(t *testing.T) {
			f := newGuestFixture(t, time.Now())
			share := f.token(t, TokenShare)
			f.app.admit = func(id [16]byte, _ Grantee) ([]byte, time.Time, bool) {
				if revoke {
					f.s.CloseGuests(id)
				}
				return []byte("grant"), time.Time{}, true
			}
			c, server, err := guestConnect(t, f, share)
			if !revoke {
				if err != nil || server == nil {
					t.Fatalf("admitted connection refused: %v", err)
				}
				select {
				case <-server.Done():
					t.Fatal("admitted connection closed")
				default:
				}
				return
			}
			if err == nil || server != nil {
				t.Fatal("revoked connection admitted")
			}
			if c != nil {
				waitForwardClosed(t, c)
			}
			// A new application admission after the close can still succeed.
			f.app.admit = nil
			if _, _, err := guestConnect(t, f, share); err != nil {
				t.Fatal("redial refused", err)
			}
		})
	}
}

func TestGuestExpirySources(t *testing.T) {
	for _, source := range []string{"member", "token", "application"} {
		t.Run(source, func(t *testing.T) {
			f := newGuestFixture(t, time.Now())
			// Admission reads the real clock, so the guest must connect
			// before this: a second leaves a slow runner its handshake.
			expires := time.Now().Add(time.Second)
			p := f.payload(TokenShare)
			switch source {
			case "member":
				cfg := f.g.cfg
				cfg.Keypair = guestKey(88)
				grantTest(t, cfg.Roster, f.signer, Grant{Kind: GrantMember, Noise: cfg.Keypair.Public, Name: "Short lived", Expires: expires})
				var err error
				f.g, err = New(cfg)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = f.g.Close() })
			case "token":
				p.ExpiresMs = expires.UnixMilli()
			case "application":
				f.app.admit = func([16]byte, Grantee) ([]byte, time.Time, bool) { return []byte("grant"), expires, true }
			}
			wire := rawGuestToken(t, f.s.cfg.Signer, f.s.cfg.Network, p, f.s.cfg.Roster.Credentials(f.s.cfg.Keypair.Public))
			_, server, err := guestConnect(t, f, wire)
			if err != nil {
				t.Fatal(err)
			}
			if got := server.Peer().Guest.Expires.UnixMilli(); got != expires.UnixMilli() {
				t.Fatalf("expires at %d, want %d", got, expires.UnixMilli())
			}
			waitForwardClosed(t, server)
		})
	}
}

// Anonymous keys cost nothing to make, so those come only to redeem an
// invite count as one guest; each key holding a share counts alone.
func TestAnonymousRedeemersCountAsOneGuest(t *testing.T) {
	f := newGuestFixture(t, time.Now())
	f.s.cfg.Limits.GuestConnsPerNetwork = 1
	if _, _, err := guestConnect(t, f, nil, anonymousConfig(guestKey(82))); err != nil {
		t.Fatal(err)
	}
	if _, _, err := guestConnect(t, f, nil, anonymousConfig(guestKey(83))); err == nil {
		t.Fatal("a fresh anonymous key passed the redeemers' bound")
	}
	holder := anonymousConfig(guestKey(84))
	if _, _, err := guestConnect(t, f, anonymousShare(t, f, holder.Keypair.Public), holder); err != nil {
		t.Fatalf("a share holder counted with the redeemers: %v", err)
	}
}
