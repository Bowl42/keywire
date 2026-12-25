package keywire

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/guest"
	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/proto"
)

type guestApp struct {
	admit  func([16]byte, Grantee) ([]byte, time.Time, bool)
	accept func(context.Context, AcceptRequest) ([]byte, error)
}

func (a *guestApp) Admit(s [16]byte, g Grantee) ([]byte, time.Time, bool) {
	if a.admit != nil {
		return a.admit(s, g)
	}
	return []byte("current grant"), time.Time{}, true
}
func (a *guestApp) Accept(ctx context.Context, r AcceptRequest) ([]byte, error) {
	if a.accept != nil {
		return a.accept(ctx, r)
	}
	return nil, ErrRefused
}

type guestFixture struct {
	s, g    *Network
	app     *guestApp
	owner   Keypair
	signer  Signer
	private ed25519.PrivateKey
	now     time.Time
}

func guestKey(seed byte) Keypair {
	var raw [32]byte
	raw[1] = seed
	private, _ := ecdh.X25519().NewPrivateKey(raw[:])
	return Keypair{Private: raw, Public: Key(private.PublicKey().Bytes())}
}

func newGuestFixture(t *testing.T, now time.Time, guestSeed ...byte) *guestFixture {
	t.Helper()
	return newGuestFixtureServing(t, now, nil, guestSeed...)
}

// newGuestFixtureServing is newGuestFixture with exts the serving Network's
// extensions, if not nil.
func newGuestFixtureServing(t *testing.T, now time.Time, exts []Extension, guestSeed ...byte) *guestFixture {
	t.Helper()
	serving := exts
	f := &guestFixture{app: &guestApp{}, now: now, owner: guestKey(12), signer: NewSigner([32]byte{13}), private: ed25519.NewKeyFromSeed(make([]byte, 32))}
	makeNet := func(seed byte, member bool, app Guests) *Network {
		signer, kp := NewSigner([32]byte{seed}), guestKey(seed+1)
		id := GenesisNetwork(signer.Public())
		r, err := OpenRoster(id, MemoryRosterStore(), func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		grantTest(t, r, signer, Grant{Kind: GrantOwnerAdd, Signing: signer.Public(), Noise: kp.Public, Node: NodeID{seed}, Name: "Synthetic owner"})
		if member {
			f.owner, f.signer = kp, signer
			kp = guestKey(seed + 2)
			grantTest(t, r, signer, Grant{Kind: GrantMember, Noise: kp.Public, Name: "Synthetic member", Expires: now.Add(time.Hour)})
		}
		// Extensions serve admitted devices only, never a guest, unless
		// they opt in.
		unserved := func(_ *Conn, st *Stream) {
			t.Error("a guest's extension stream was served")
			st.Reset(CodeCancel)
		}
		exts := []Extension{{Service: FirstExtensionService, Serve: unserved}, {Service: LastExtensionService, Serve: unserved}}
		if app != nil && serving != nil {
			exts = serving
		}
		cfg := Config{App: testApp, Network: id, Keypair: kp, Signer: signer, Roster: r, Guests: app, Limits: DefaultLimits(), Extensions: exts}
		if app != nil {
			cfg.GuestRosters = MemoryGuestRosterStore()
		}
		n, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close() })
		return n
	}
	seed := byte(20)
	if len(guestSeed) != 0 {
		seed = guestSeed[0]
	}
	f.s, f.g = makeNet(10, false, f.app), makeNet(seed, true, nil)
	return f
}

func rawGuestToken(t *testing.T, signer Signer, network NetworkID, p *wirepb.TokenPayload, chain [][]byte) *wirepb.Token {
	t.Helper()
	payload, err := proto.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := roster.SignBytes(signer.private, guest.Message([32]byte(network), payload))
	if err != nil {
		t.Fatal(err)
	}
	pub := signer.Public()
	env := append([]byte{1}, pub[:]...)
	env = append(env, sig...)
	env = append(env, payload...)
	return &wirepb.Token{Envelope: env, Chain: chain}
}

func (f *guestFixture) payload(kind TokenKind) *wirepb.TokenPayload {
	node, _ := f.s.cfg.Roster.NodeOf(f.s.cfg.Keypair.Public)
	p := &wirepb.TokenPayload{Kind: wirepb.TokenKind(kind), NodeId: node[:], ShareId: []byte("synthetic-share!"), Grant: []byte("synthetic grant")}
	if kind == TokenInvite {
		p.ExpiresMs = f.now.Add(time.Hour).UnixMilli()
		p.InviteKey = f.private[32:]
	} else {
		p.Grantee = f.g.cfg.Network[:]
	}
	return p
}
func (f *guestFixture) token(t *testing.T, kind TokenKind) *wirepb.Token {
	return rawGuestToken(t, f.s.cfg.Signer, f.s.cfg.Network, f.payload(kind), f.s.cfg.Roster.Credentials(f.s.cfg.Keypair.Public))
}
func (f *guestFixture) hello(t *testing.T, share bool) *wirepb.GuestHello {
	h := &wirepb.GuestHello{Network: f.g.cfg.Network[:], Records: f.g.cfg.Roster.Credentials(f.g.cfg.Keypair.Public)}
	if share {
		h.Share = f.token(t, TokenShare)
	}
	return h
}
func encodeGuest(t *testing.T, m proto.Message) []byte {
	t.Helper()
	b, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type guestConnection struct {
	c   *Conn
	err error
}

func guestConnect(t *testing.T, f *guestFixture, share *wirepb.Token, configs ...Config) (*Conn, *Conn, error) {
	t.Helper()
	a, b := net.Pipe()
	local, remote := newFramedStream(a), newFramedStream(b)
	t.Cleanup(func() { _ = local.Close(); _ = remote.Close() })
	result := make(chan guestConnection, 1)
	go func() {
		cfg := f.s.cfg
		cfg.guestEpoch = f.s.guestRevocation
		hs, peer, err := acceptHandshake(testCtx(t), testCtx(t), remote, cfg, false)
		if err != nil {
			_ = remote.Close()
			result <- guestConnection{err: err}
			return
		}
		c := f.s.track(f.s.acceptedConn(remote, hs, peer), true)
		if c == nil {
			err = ErrBusy
		}
		result <- guestConnection{c, err}
	}()
	cfg := f.g.cfg
	if len(configs) != 0 {
		cfg = configs[0]
	}
	c, err := dialGuestPath(testCtx(t), local, cfg, f.s.cfg.Network, f.s.cfg.Keypair.Public, share, false)
	if c != nil {
		t.Cleanup(func() { _ = c.Close() })
	}
	accepted := <-result
	if err != nil {
		return nil, accepted.c, fmt.Errorf("%w (accept: %v)", err, accepted.err)
	}
	return c, accepted.c, accepted.err
}

func TestGuestConnection(t *testing.T) {
	f := newGuestFixture(t, time.Now())
	before := f.s.cfg.Roster.Records()
	c, server, err := guestConnect(t, f, f.token(t, TokenShare))
	if err != nil {
		t.Fatal(err)
	}
	peer := server.Peer()
	if peer.Role != RoleGuest || peer.Guest.Network != f.g.cfg.Network || string(peer.Guest.Grant) != "current grant" || peer.Guest.Share != [16]byte([]byte("synthetic-share!")) {
		t.Fatalf("wrong peer: %+v", peer)
	}
	st, err := c.OpenStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	incoming, err := server.acceptStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	st.Reset(CodeCancel)
	incoming.Reset(CodeCancel)
	for _, service := range []byte{1, 2, 3, 4, FirstExtensionService, LastExtensionService} {
		requireGuestReset(t, c, service)
	}
	if _, err := server.OpenExtensionStream(testCtx(t), FirstExtensionService); !errors.Is(err, ErrNotExtension) {
		t.Fatalf("extension stream to a guest: %v", err)
	}
	if !reflect.DeepEqual(before, f.s.cfg.Roster.Records()) {
		t.Fatal("guest changed host roster")
	}
	grantTest(t, f.s.cfg.Roster, f.s.cfg.Signer, Grant{Kind: GrantNetwork, Name: "Synthetic renamed"})
	select {
	case <-server.Done():
		t.Fatal("roster change closed guest")
	default:
	}
	if err := server.syncRoster(testCtx(t)); err == nil {
		t.Fatal("guest synced roster")
	}
}

func requireGuestReset(t *testing.T, c *Conn, service byte) {
	t.Helper()
	st, err := c.openServiceStream(testCtx(t), service)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Reset(CodeCancel)
	if _, err := st.Read(make([]byte, 1)); err == nil {
		t.Fatalf("service %d allowed", service)
	}
}
