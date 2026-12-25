package keywire

import (
	"errors"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/noise"
	"github.com/openvandra/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/proto"
)

type guestHelloCase struct {
	name    string
	hello   *wirepb.GuestHello
	key     Keypair
	refused bool
}

func guestHelloCases(t *testing.T, f *guestFixture) []guestHelloCase {
	t.Helper()
	cases := []guestHelloCase{{"valid-share", f.hello(t, true), f.g.cfg.Keypair, false}, {"valid-invite-only", f.hello(t, false), f.g.cfg.Keypair, false}}
	add := func(name string, edit func(*wirepb.GuestHello)) {
		h := f.hello(t, true)
		edit(h)
		cases = append(cases, guestHelloCase{name, h, f.g.cfg.Keypair, true})
	}
	add("owner-chain", func(h *wirepb.GuestHello) { h.Records = f.g.cfg.Roster.Credentials(f.owner.Public) })
	cases[len(cases)-1].key = f.owner
	add("static-mismatch", func(h *wirepb.GuestHello) {})
	cases[len(cases)-1].key = guestKey(99)
	add("wrong-record-network", func(h *wirepb.GuestHello) { h.Records = f.s.cfg.Roster.Records() })
	add("same-network", func(h *wirepb.GuestHello) { h.Network = f.s.cfg.Network[:] })
	add("bad-network-length", func(h *wirepb.GuestHello) { h.Network = h.Network[:31] })
	add("too-many-records", func(h *wirepb.GuestHello) { h.Records = make([][]byte, 17) })
	add("no-records", func(h *wirepb.GuestHello) { h.Records = nil })
	add("invite-as-share", func(h *wirepb.GuestHello) { h.Share = f.token(t, TokenInvite) })
	add("wrong-grantee", func(h *wirepb.GuestHello) {
		p := f.payload(TokenShare)
		p.Grantee = f.s.cfg.Network[:]
		h.Share = rawGuestToken(t, f.s.cfg.Signer, f.s.cfg.Network, p, h.Share.Chain)
	})
	add("another-node", func(h *wirepb.GuestHello) {
		signer := NewSigner([32]byte{31})
		kp := guestKey(32)
		node := NodeID{31}
		grantTest(t, f.s.cfg.Roster, f.s.cfg.Signer, Grant{Kind: GrantOwnerAdd, Signing: signer.Public(), Noise: kp.Public, Node: node, Name: "Another node"})
		p := f.payload(TokenShare)
		p.NodeId = node[:]
		h.Share = rawGuestToken(t, signer, f.s.cfg.Network, p, f.s.cfg.Roster.Credentials(kp.Public))
	})
	add("expired-member", func(h *wirepb.GuestHello) {
		r, err := OpenRoster(f.g.cfg.Network, MemoryRosterStore(), func() time.Time { return f.now.Add(-time.Minute) })
		if err != nil {
			t.Fatal(err)
		}
		grantTest(t, r, f.signer, Grant{Kind: GrantOwnerAdd, Signing: f.signer.Public(), Noise: f.owner.Public, Node: NodeID{20}, Name: "Owner"})
		grantTest(t, r, f.signer, Grant{Kind: GrantMember, Noise: f.g.cfg.Keypair.Public, Name: "Expired", Expires: f.now.Add(-time.Millisecond)})
		h.Records = r.Records()
	})
	return cases
}

func runGuestHello(t *testing.T, f *guestFixture, h *wirepb.GuestHello, key Keypair) (Peer, error) {
	t.Helper()
	a, b := net.Pipe()
	local, remote := newFramedStream(a), newFramedStream(b)
	defer func() { _ = local.Close(); _ = remote.Close() }()
	type outcome struct {
		peer Peer
		err  error
	}
	result := make(chan outcome, 1)
	go func() {
		_, p, err := acceptHandshake(testCtx(t), testCtx(t), remote, f.s.cfg, false)
		_ = remote.Close()
		result <- outcome{p, err}
	}()
	hs, err := noise.New(noise.Config{Pattern: noise.IK, Initiator: true, Prologue: prologue(testApp, f.s.cfg.Network, patternGuest), Static: key.noise(), RemoteStatic: f.s.cfg.Keypair.Public[:]})
	if err != nil {
		t.Fatal(err)
	}
	first, err := hs.WriteMessage(encodeGuest(t, h))
	if err != nil {
		t.Fatal(err)
	}
	if err := local.Write(testCtx(t), append([]byte{wireVersion, patternGuest}, first...)); err != nil {
		t.Fatal(err)
	}
	reply, readErr := local.ReadInto(testCtx(t), nil)
	got := <-result
	// Only an ended share is answered, and only to its grantee.
	if got.err == nil || errors.Is(got.err, ErrShareEnded) {
		if readErr != nil {
			t.Fatal(readErr)
		}
		payload, err := hs.ReadMessage(reply)
		if err != nil {
			t.Fatal(err)
		}
		var r wirepb.GuestReply
		if err := proto.Unmarshal(payload, &r); err != nil || r.ShareEnded != (got.err != nil) {
			t.Fatalf("reply %v, %v for %v", &r, err, got.err)
		}
	} else if readErr == nil {
		t.Fatal("refused guest got reply")
	}
	return got.peer, got.err
}

func TestGuestHelloAdmission(t *testing.T) {
	f := newGuestFixture(t, time.Now())
	for _, c := range guestHelloCases(t, f) {
		t.Run(c.name, func(t *testing.T) {
			before := f.s.cfg.Roster.Records()
			peer, err := runGuestHello(t, f, c.hello, c.key)
			if (err != nil) != c.refused {
				t.Fatalf("peer=%+v err=%v refused=%v", peer, err, c.refused)
			}
			if !reflect.DeepEqual(before, f.s.cfg.Roster.Records()) {
				t.Fatal("guest mutated host roster")
			}
		})
	}
	f.app.admit = func([16]byte, Grantee) ([]byte, time.Time, bool) { return nil, time.Time{}, false }
	if _, err := runGuestHello(t, f, f.hello(t, true), f.g.cfg.Keypair); !errors.Is(err, ErrShareEnded) {
		t.Fatal("revoked share not refused as ended:", err)
	}
	for _, name := range []string{"expired-admission", "oversized-grant"} {
		f.app.admit = func([16]byte, Grantee) ([]byte, time.Time, bool) {
			if name == "oversized-grant" {
				return make([]byte, 4097), time.Time{}, true
			}
			return []byte("grant"), f.now.Add(-time.Millisecond), true
		}
		_, err := runGuestHello(t, f, f.hello(t, true), f.g.cfg.Keypair)
		if err == nil || errors.Is(err, ErrShareEnded) != (name == "expired-admission") {
			t.Fatal(name, err)
		}
	}
	f.s.cfg.Guests = nil
	if _, err := runGuestHello(t, f, f.hello(t, false), f.g.cfg.Keypair); err == nil {
		t.Fatal("guest accepted without application")
	}
}

func TestGuestHandshakeLimit(t *testing.T) {
	f := newGuestFixture(t, time.Now())
	for range cap(f.s.cfg.guestPending) {
		f.s.cfg.guestPending <- struct{}{}
	}
	if _, err := runGuestHello(t, f, f.hello(t, false), f.g.cfg.Keypair); err == nil {
		t.Fatal("guest handshake limit ignored")
	}
	// Member handshakes use their own admission and remain available.
	key := guestKey(66)
	grantTest(t, f.s.cfg.Roster, f.s.cfg.Signer, Grant{Kind: GrantMember, Noise: key.Public, Name: "Member", Expires: f.now.Add(time.Hour)})
	a, b := net.Pipe()
	local, remote := newFramedStream(a), newFramedStream(b)
	defer func() { _ = local.Close(); _ = remote.Close() }()
	result := make(chan error, 1)
	go func() { _, _, err := acceptHandshake(testCtx(t), testCtx(t), remote, f.s.cfg, false); result <- err }()
	if _, err := dialHandshake(testCtx(t), local, testApp, f.s.cfg.Network, key, f.s.cfg.Keypair.Public, nil, 0); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	for range cap(f.s.cfg.guestPending) {
		<-f.s.cfg.guestPending
	}
}

func TestGuestAuthenticationNeverCombinesWithLocalRoster(t *testing.T) {
	for _, owner := range []bool{false, true} {
		t.Run(map[bool]string{false: "member", true: "owner"}[owner], func(t *testing.T) {
			f := newGuestFixture(t, time.Now())
			g := Grant{Kind: GrantMember, Noise: f.g.cfg.Keypair.Public, Name: "Same key", Expires: f.now.Add(time.Hour)}
			if owner {
				g.Kind = GrantOwnerAdd
				g.Signing = NewSigner([32]byte{99}).Public()
			}
			grantTest(t, f.s.cfg.Roster, f.s.cfg.Signer, g)
			c, server, err := guestConnect(t, f, f.token(t, TokenShare))
			if err != nil {
				t.Fatal(err)
			}
			if server.Peer().Role != RoleGuest || server.sync != nil || f.s.directNode(f.g.cfg.Keypair.Public) != nil {
				t.Fatal("guest combined with member authentication")
			}
			for _, service := range []byte{1, 2, 3, 4} {
				requireGuestReset(t, c, service)
			}
			// Returned guest metadata cannot change the connection's authorization.
			p := server.Peer()
			p.Guest.Share = [16]byte{}
			p.Guest.Network = f.s.cfg.Network
			p.Guest.Grant[0] ^= 1
			if server.Peer().Guest.Network != f.g.cfg.Network || string(server.Peer().Guest.Grant) != "current grant" {
				t.Fatal("peer metadata mutated authorization")
			}
		})
	}
}

func TestGuestHandshakeReleasesMemberSlot(t *testing.T) {
	f := newGuestFixture(t, time.Now())
	f.s.pending <- struct{}{}
	f.s.cfg.guestStarted = func() { <-f.s.pending }
	if _, err := runGuestHello(t, f, f.hello(t, false), f.g.cfg.Keypair); err != nil {
		t.Fatal(err)
	}
	if len(f.s.pending) != 0 || len(f.s.cfg.guestPending) != 0 {
		t.Fatal("handshake slots not released")
	}
}
