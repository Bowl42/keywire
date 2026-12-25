package keywire

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/wirepb"
)

func redeemGuest(t *testing.T, c *Conn, wire *wirepb.Token, signature []byte, data []byte, nameRecords ...[]byte) wirepb.InviteStatus {
	t.Helper()
	st, err := c.openServiceStream(testCtx(t), 4)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Reset(CodeCancel)
	stop := context.AfterFunc(testCtx(t), func() { st.Reset(CodeCancel) })
	defer stop()
	if err := writeInviteFrame(st, &wirepb.InviteAccept{Invite: wire, Signature: signature, NameRecords: nameRecords, Data: data}); err != nil {
		t.Fatal(err)
	}
	var response wirepb.InviteAccepted
	if err := readInviteFrame(st, &response); err != nil {
		t.Fatal(err)
	}
	return response.Status
}

func TestGuestInviteAccept(t *testing.T) {
	for _, name := range []string{"accepted", "replay", "wrong-key", "expired", "app-refused", "app-busy", "long-data", "wrong-node", "wrong-kind", "bad-app-share"} {
		t.Run(name, func(t *testing.T) {
			f := newGuestFixture(t, time.Now())
			c, server, err := guestConnect(t, f, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, service := range []byte{0, 1, 2, 3} {
				requireGuestReset(t, c, service)
			}
			invite := f.token(t, TokenInvite)
			binding := c.hash
			key := f.private
			var data []byte
			expect := wirepb.InviteStatus_INVITE_STATUS_REFUSED
			var request AcceptRequest
			f.app.accept = func(_ context.Context, r AcceptRequest) ([]byte, error) {
				request = r
				return f.s.SignShare(r.Share, r.Grantee, r.Grant, time.Time{})
			}
			switch name {
			case "accepted":
				expect = wirepb.InviteStatus_INVITE_STATUS_ACCEPTED
				data = bytes.Repeat([]byte{7}, MaxInviteData)
			case "replay":
				other, _, err := guestConnect(t, f, nil)
				if err != nil {
					t.Fatal(err)
				}
				binding = other.hash
			case "wrong-key":
				key = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
			case "expired":
				p := f.payload(TokenInvite)
				p.ExpiresMs = f.now.Add(-time.Second).UnixMilli()
				invite = rawGuestToken(t, f.s.cfg.Signer, f.s.cfg.Network, p, invite.Chain)
			case "app-refused":
				f.app.accept = func(context.Context, AcceptRequest) ([]byte, error) { return nil, errors.New("application refusal") }
			case "app-busy":
				f.app.accept = func(context.Context, AcceptRequest) ([]byte, error) { return nil, ErrBusy }
				expect = wirepb.InviteStatus_INVITE_STATUS_BUSY
			case "long-data":
				data = make([]byte, MaxInviteData+1)
			case "wrong-node":
				p := f.payload(TokenInvite)
				p.NodeId = make([]byte, 16)
				invite = rawGuestToken(t, f.s.cfg.Signer, f.s.cfg.Network, p, invite.Chain)
			case "wrong-kind":
				invite = f.token(t, TokenShare)
			case "bad-app-share":
				f.app.accept = func(context.Context, AcceptRequest) ([]byte, error) { return []byte{1}, nil }
			}
			signature := ed25519.Sign(key, inviteMessage("keywire invite v1", binding, f.g.cfg.Network))
			if got := redeemGuest(t, c, invite, signature, data); got != expect {
				t.Fatalf("status %v, want %v", got, expect)
			}
			if name == "accepted" && (!bytes.Equal(request.Data, data) || request.Device != f.g.cfg.Keypair.Public || request.Grantee != (Grantee{ID: [32]byte(f.g.cfg.Network)}) || string(request.Grant) != "synthetic grant") {
				t.Fatalf("wrong accept request %+v", request)
			}
			requireGuestReset(t, c, 4)
			select {
			case <-server.Done():
				t.Fatal("redemption unexpectedly closed connection")
			default:
			}
		})
	}
}

func TestGuestAcceptInviteHelper(t *testing.T) {
	f := newGuestFixture(t, time.Now())
	data := bytes.Repeat([]byte{9}, MaxInviteData)
	f.app.accept = func(_ context.Context, r AcceptRequest) ([]byte, error) {
		if !bytes.Equal(r.Data, data) {
			t.Errorf("data: %d bytes", len(r.Data))
		}
		return f.s.SignShare(r.Share, r.Grantee, r.Grant, time.Time{})
	}
	c, _, err := guestConnect(t, f, nil)
	if err != nil {
		t.Fatal(err)
	}
	invite := encodeGuest(t, f.token(t, TokenInvite))
	if _, err := c.AcceptInvite(testCtx(t), invite, f.private, make([]byte, MaxInviteData+1), nil); !errors.Is(err, ErrRefused) {
		t.Fatalf("over-limit data: %v", err)
	}
	share, err := c.AcceptInvite(testCtx(t), invite, f.private, data, nil)
	if err != nil {
		t.Fatal(err)
	}
	token, err := VerifyToken(share, f.s.cfg.Network, time.Now())
	if err != nil || token.Kind != TokenShare || token.Grantee != (Grantee{ID: [32]byte(f.g.cfg.Network)}) {
		t.Fatal(token, err)
	}
	if _, err := c.AcceptInvite(testCtx(t), invite, f.private, nil, nil); err == nil {
		t.Fatal("second attempt allowed")
	}
}

type guestHeaderReader struct {
	header *bytes.Reader
	reads  int
}

func (r *guestHeaderReader) Read(b []byte) (int, error) {
	r.reads++
	if r.reads > 1 {
		panic("oversized frame body was read")
	}
	return r.header.Read(b)
}
func TestGuestInviteFrameLimit(t *testing.T) {
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], maxInviteFrame+1)
	r := &guestHeaderReader{header: bytes.NewReader(header[:])}
	if err := readInviteFrame(r, &wirepb.InviteAccept{}); !errors.Is(err, ErrRefused) {
		t.Fatal(err)
	}
	reader := bytes.NewReader(header[:])
	message := new(wirepb.InviteAccept)
	allocations := testing.AllocsPerRun(10, func() { reader.Reset(header[:]); _ = readInviteFrame(reader, message) })
	if allocations > 1 {
		t.Fatalf("oversized frame allocated a body: %g allocations", allocations)
	}
	f := newGuestFixture(t, time.Now())
	c, _, err := guestConnect(t, f, nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.openServiceStream(testCtx(t), 4)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write(header[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(st, make([]byte, 1)); err == nil {
		t.Fatal("oversized stream accepted")
	}
}

func TestGuestInviteBusyAndCancellation(t *testing.T) {
	f := newGuestFixture(t, time.Now())
	entered, finished := make(chan struct{}), make(chan struct{})
	f.app.accept = func(ctx context.Context, _ AcceptRequest) ([]byte, error) {
		close(entered)
		<-ctx.Done()
		close(finished)
		return nil, ctx.Err()
	}
	first, server, err := guestConnect(t, f, nil)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := guestConnect(t, f, nil)
	if err != nil {
		t.Fatal(err)
	}
	invite := f.token(t, TokenInvite)
	st, err := first.openServiceStream(testCtx(t), 4)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(f.private, inviteMessage("keywire invite v1", first.hash, f.g.cfg.Network))
	if err := writeInviteFrame(st, &wirepb.InviteAccept{Invite: invite, Signature: signature}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-testCtx(t).Done():
		t.Fatal("app not entered")
	}
	signature = ed25519.Sign(f.private, inviteMessage("keywire invite v1", second.hash, f.g.cfg.Network))
	if status := redeemGuest(t, second, invite, signature, nil); status != wirepb.InviteStatus_INVITE_STATUS_BUSY {
		t.Fatal(status)
	}
	_ = server.Close()
	select {
	case <-finished:
	case <-testCtx(t).Done():
		t.Fatal("accept not canceled")
	}
}
