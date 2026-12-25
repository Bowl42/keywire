package keywire

import (
	"context"
	"crypto/ed25519"
	"io"
	"net"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/wirepb"
)

func guestRelayConnect(t *testing.T, r *Relay, f *guestFixture, build func([]byte) *wirepb.RelayHello, configs ...Config) (*Conn, *relaySession, error) {
	t.Helper()
	a, b := net.Pipe()
	local, remote := newFramedStream(a), newFramedStream(b)
	t.Cleanup(func() { _ = local.Close(); _ = remote.Close() })
	type outcome struct {
		session *relaySession
		err     error
	}
	result := make(chan outcome, 1)
	go func() {
		hs, id, p, err := handshakeAsDialed(testCtx(t), r, remote)
		if err != nil {
			_ = remote.Close()
			result <- outcome{err: err}
			return
		}
		s := r.attach(remote, hs, id, p)
		if s == nil {
			err = ErrBusy
		}
		result <- outcome{s, err}
	}()
	cfg := f.g.cfg
	if len(configs) != 0 {
		cfg = configs[0]
	}
	hs, err := dialRelayHello(testCtx(t), local, cfg, f.s.cfg.Network, build)
	if err != nil {
		t.Fatal(err)
	}
	got := <-result
	if got.err != nil {
		return nil, nil, got.err
	}
	c := newConn(local, hs, Peer{}, true, DefaultLimits(), nil)
	t.Cleanup(func() { _ = c.Close(); r.remove(got.session) })
	return c, got.session, nil
}

func guestRelayHello(t *testing.T, f *guestFixture, invite bool) func([]byte) *wirepb.RelayHello {
	return func(binding []byte) *wirepb.RelayHello {
		h := &wirepb.RelayHello{Guest: f.hello(t, !invite)}
		if invite {
			h.Invite = f.token(t, TokenInvite)
			h.InviteSignature = ed25519.Sign(f.private, inviteMessage("keywire invite relay v1", binding, f.g.cfg.Network))
		}
		return h
	}
}

func TestGuestRelayAdmission(t *testing.T) {
	for _, name := range []string{"share", "invite", "mixed-records", "mixed-tokens", "bad-signature", "missing-invite", "signature-with-share", "wrong-network", "expired", "wrong-grantee", "owner-chain", "knock"} {
		t.Run(name, func(t *testing.T) {
			f := newGuestFixture(t, time.Now())
			r := relayTestServer(t, RelayConfig{})
			_, _, err := guestRelayConnect(t, r, f, func(binding []byte) *wirepb.RelayHello {
				h := guestRelayHello(t, f, name == "invite" || name == "bad-signature")(binding)
				switch name {
				case "mixed-records":
					h.Records = f.s.cfg.Roster.Records()
				case "mixed-tokens":
					h.Invite = f.token(t, TokenInvite)
				case "bad-signature":
					h.InviteSignature[0] ^= 1
				case "missing-invite":
					h.Guest.Share = nil
				case "signature-with-share":
					h.InviteSignature = []byte{1}
				case "wrong-network":
					h.Guest.Network = f.s.cfg.Network[:]
				case "expired":
					p := f.payload(TokenShare)
					p.ExpiresMs = f.now.UnixMilli()
					h.Guest.Share = rawGuestToken(t, f.s.cfg.Signer, f.s.cfg.Network, p, h.Guest.Share.Chain)
				case "wrong-grantee":
					p := f.payload(TokenShare)
					p.Grantee = f.s.cfg.Network[:]
					h.Guest.Share = rawGuestToken(t, f.s.cfg.Signer, f.s.cfg.Network, p, h.Guest.Share.Chain)
				case "owner-chain":
					h.Guest.Records = f.g.cfg.Roster.Credentials(f.owner.Public)
				case "knock":
					h.Knock = true
				}
				return h
			})
			allowed := name == "share" || name == "invite"
			if (err == nil) != allowed {
				t.Fatalf("allowed %v err %v", allowed, err)
			}
		})
	}
}

func TestGuestRelayBoundsAndTarget(t *testing.T) {
	for _, bound := range []string{"total", "network", "grantee"} {
		t.Run(bound, func(t *testing.T) {
			f := newGuestFixture(t, time.Now())
			cfg := RelayConfig{}
			switch bound {
			case "total":
				cfg.GuestSessions = 1
			case "network":
				cfg.GuestSessionsPerNetwork = 1
			case "grantee":
				cfg.GuestSessionsPerGrantee = 1
			}
			r := relayTestServer(t, cfg)
			via, session, err := guestRelayConnect(t, r, f, guestRelayHello(t, f, false))
			if err != nil {
				t.Fatal(err)
			}
			node, _ := f.s.cfg.Roster.NodeOf(f.s.cfg.Keypair.Public)
			if status := relayStatus(t, via, NodeID{99}); status != wirepb.ForwardStatus_FORWARD_STATUS_REFUSED {
				t.Fatal(status)
			}
			if status := relayStatus(t, via, node); status != wirepb.ForwardStatus_FORWARD_STATUS_UNREACHABLE {
				t.Fatal(status)
			}
			if _, _, err := guestRelayConnect(t, r, f, guestRelayHello(t, f, false)); err == nil {
				t.Fatal("guest bound ignored")
			}
			// A guest of another Network counts against the Network it
			// reaches, not against the first guest's Network.
			other := newGuestFixture(t, f.now, 50)
			if _, _, err := guestRelayConnect(t, r, other, guestRelayHello(t, other, false)); (err == nil) != (bound == "grantee") {
				t.Fatalf("other guest Network: %v", err)
			}
			// Member and owner capacity is independent of guest capacity.
			_, owner := relayTestConnect(t, r, f.s)
			if owner.conn.Peer().Role != RoleOwner {
				t.Fatal("owner affected")
			}
			if session.conn.Peer().Node != (NodeID{}) {
				t.Fatal("guest registered as owner")
			}
			for _, service := range []byte{0, 1, 3, 4} {
				requireGuestReset(t, via, service)
			}
		})
	}
	for _, cfg := range []RelayConfig{{GuestSessions: -1}, {GuestSessionsPerNetwork: -1}, {GuestSessionsPerGrantee: -1}} {
		if _, err := NewRelay(cfg); err == nil {
			t.Fatal("negative guest bound accepted")
		}
	}
}

func TestGuestRelayEndToEnd(t *testing.T) {
	for _, tc := range []struct {
		name              string
		invite, anonymous bool
	}{
		{"network-share", false, false}, {"network-invite", true, false}, {"anonymous-share", false, true}, {"anonymous-invite", true, true},
	} {
		invite := tc.invite
		t.Run(tc.name, func(t *testing.T) {
			f := newGuestFixture(t, time.Now())
			cfg := f.g.cfg
			if tc.anonymous {
				cfg = anonymousConfig(guestKey(80))
			}
			r := relayTestServer(t, RelayConfig{})
			_, _ = relayTestConnect(t, r, f.s)
			a, b := net.Pipe()
			local, remote := newFramedStream(a), newFramedStream(b)
			t.Cleanup(func() { _ = local.Close(); _ = remote.Close() })
			result := make(chan *relaySession, 1)
			go func() {
				hs, id, p, err := handshakeAsDialed(testCtx(t), r, remote)
				if err != nil {
					_ = remote.Close()
					result <- nil
					return
				}
				result <- r.attach(remote, hs, id, p)
			}()
			kind := TokenShare
			var private ed25519.PrivateKey
			if invite {
				kind = TokenInvite
				private = f.private
			}
			wire := f.token(t, kind)
			if tc.anonymous && !invite {
				wire = anonymousShare(t, f, cfg.Keypair.Public)
			}
			verified, err := verifyToken(wire, f.s.cfg.Network, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			c, err := dialGuestRelayPath(testCtx(t), local, cfg, f.s.cfg.Network, f.s.cfg.Keypair.Public, wire, verified, private)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })
			session := <-result
			if session == nil {
				t.Fatal("relay refused")
			}
			t.Cleanup(func() { r.remove(session) })
			server, err := acceptFrom(testCtx(t), f.s, cfg.Keypair.Public)
			if err != nil {
				t.Fatal(err)
			}
			if server.Peer().Guest.Anonymous != tc.anonymous {
				t.Fatal("wrong guest identity")
			}
			if !server.Peer().Relayed || !server.Peer().Forwarded || server.Peer().Role != RoleGuest || !c.Peer().Relayed {
				t.Fatal("wrong guest path")
			}
			if invite {
				f.app.accept = func(_ context.Context, req AcceptRequest) ([]byte, error) {
					return f.s.SignShare(req.Share, req.Grantee, req.Grant, time.Time{})
				}
				if _, err := c.AcceptInvite(testCtx(t), encodeGuest(t, wire), private, []byte("data"), nil); err != nil {
					t.Fatal(err)
				}
			} else {
				st, err := c.OpenStream(testCtx(t))
				if err != nil {
					t.Fatal(err)
				}
				incoming, err := server.acceptStream(testCtx(t))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := st.Write([]byte("synthetic payload")); err != nil {
					t.Fatal(err)
				}
				b := make([]byte, 17)
				if _, err := io.ReadFull(incoming, b); err != nil || string(b) != "synthetic payload" {
					t.Fatal(string(b), err)
				}
				st.Reset(CodeCancel)
				incoming.Reset(CodeCancel)
			}
		})
	}
}

func TestGuestRelayLeavesMemberForwardingAvailable(t *testing.T) {
	f := newGuestFixture(t, time.Now())
	r := relayTestServer(t, RelayConfig{GuestSessions: 1})
	_, _, err := guestRelayConnect(t, r, f, guestRelayHello(t, f, false))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = relayTestConnect(t, r, f.s)
	kp := guestKey(88)
	grantTest(t, f.s.cfg.Roster, f.s.cfg.Signer, Grant{Kind: GrantMember, Noise: kp.Public, Name: "Local member", Expires: f.now.Add(time.Hour)})
	member, err := New(Config{App: testApp, Network: f.s.cfg.Network, Keypair: kp, Roster: f.s.cfg.Roster, Limits: DefaultLimits()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = member.Close() })
	via, s := relayTestConnect(t, r, member)
	if s.conn.Peer().Role != RoleMember {
		t.Fatal("member admitted as guest")
	}
	c, err := member.dialVia(testCtx(t), via, f.s.cfg.Keypair.Public)
	if err != nil {
		t.Fatal(err)
	}
	server, err := acceptFrom(testCtx(t), f.s, kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	if server.Peer().Role != RoleMember || server.Peer().Guest != nil {
		t.Fatal("guest authentication leaked into member flow")
	}
	st, err := c.OpenStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	incoming, err := server.acceptStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	var b [2]byte
	if _, err := io.ReadFull(incoming, b[:]); err != nil || string(b[:]) != "ok" {
		t.Fatal(err)
	}
	st.Reset(CodeCancel)
	incoming.Reset(CodeCancel)
}
