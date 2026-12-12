package keywire

import (
	"reflect"
	"testing"
	"time"

	"github.com/Bowl42/keywire/go/internal/mux"
	"github.com/Bowl42/keywire/go/internal/wirepb"
)

// Exercise the target's inner handshake on a local carrier, independently
// of any outer relay admission. A refused target must never send success.
func targetHandshake(t *testing.T, n *Network, transit bool, dial func(msgPath) error) {
	t.Helper()
	r := relayTestServer(t, RelayConfig{})
	c, s := relayTestConnect(t, r, n)
	done := make(chan *Conn, 1)
	c.registerService(transitDelivery, func(st *mux.Stream) {
		go func() {
			conn := n.forwardHandshakePath(st, c, func() {}, transit)
			if conn == nil {
				_ = st.Close()
			}
			done <- conn
		}()
	})
	st, err := s.conn.openServiceStream(testCtx(t), transitDelivery)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Reset(CodeCancel)
	err = dial(newFramedStream(st))
	select {
	case conn := <-done:
		if conn != nil {
			defer func() { _ = conn.Close() }()
		}
		if transit && (conn != nil || err == nil) {
			t.Error("refused target returned success")
		}
		if !transit && (conn == nil || err != nil) {
			t.Errorf("single-site admission failed: %v", err)
		}
	case <-testCtx(t).Done():
		t.Fatal("target handshake stalled")
	}
}

func TestTransitTargetMember(t *testing.T) {
	f := newForwardFixture(t, nil)
	key := guestKey(77)
	roster := networkRoster(t, testNetwork, key.Public)
	before := f.b.net.cfg.Roster.Records()
	dial := func(path msgPath) error {
		_, err := dialHandshake(testCtx(t), path, testApp, testNetwork, key, f.b.kp.Public, roster.Credentials(key.Public), 0)
		return err
	}
	targetHandshake(t, f.b.net, true, dial)
	if !reflect.DeepEqual(before, f.b.net.cfg.Roster.Records()) {
		t.Error("member credentials changed target roster")
	}
	targetHandshake(t, f.b.net, false, dial)
	if role, _, ok := f.b.net.cfg.Roster.Admit(key.Public); !ok || role != RoleMember {
		t.Fatal("single-site member missing")
	}
	targetHandshake(t, f.b.net, true, dial)
}

func TestTransitTargetGuest(t *testing.T) {
	for _, tc := range []string{"network-share", "anonymous-without-share"} {
		t.Run(tc, func(t *testing.T) {
			f := newGuestFixture(t, time.Now())
			cfg := anonymousConfig(guestKey(86))
			var share *wirepb.Token
			if tc == "network-share" {
				cfg = f.g.cfg
				share = f.token(t, TokenShare)
			}
			called := false
			f.app.admit = func([16]byte, Grantee) ([]byte, time.Time, bool) { called = true; return nil, time.Time{}, true }
			dial := func(path msgPath) error {
				_, err := dialGuestHandshake(testCtx(t), path, cfg, f.s.cfg.Network, f.s.cfg.Keypair.Public, share)
				return err
			}
			targetHandshake(t, f.s, true, dial)
			if ids, err := f.s.cfg.GuestRosters.Networks(); err != nil || len(ids) != 0 || called {
				t.Errorf("guest side effects: tracked=%d admitted=%v err=%v", len(ids), called, err)
			}
			targetHandshake(t, f.s, false, dial)
		})
	}
}

func TestTransitLearnsOwner(t *testing.T) {
	source := networkRoster(t, testNetwork)
	key := guestKey(88).Public
	grantTest(t, source, testSigner, Grant{Kind: GrantOwnerAdd, Signing: NewSigner([32]byte{88}).Public(), Noise: key, Name: "Owner"})
	target := networkRoster(t, testNetwork)
	if _, err := target.applyCredentials(source.Credentials(key), &key); err != nil {
		t.Fatal(err)
	}
	if role, _, ok := target.Admit(key); !ok || role != RoleOwner {
		t.Fatal("eligible owner was not learned")
	}
}
