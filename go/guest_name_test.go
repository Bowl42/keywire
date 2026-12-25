package keywire

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

func TestGuestInviteNameProof(t *testing.T) {
	for _, name := range []string{"proven", "none", "other-network", "forged", "too-many"} {
		t.Run(name, func(t *testing.T) {
			f := newGuestFixture(t, time.Now())
			grantTest(t, f.g.cfg.Roster, f.signer, Grant{Kind: GrantNetwork, Name: "Synthetic guest network"})
			grantTest(t, f.s.cfg.Roster, f.s.cfg.Signer, Grant{Kind: GrantNetwork, Name: "Synthetic serving network"})
			proof := f.g.cfg.Roster.NameProof(f.g.cfg.Keypair.Public, MaxNameRecords)
			if len(proof) != 1 {
				t.Fatalf("proof of %d records", len(proof))
			}
			var request *AcceptRequest
			f.app.accept = func(_ context.Context, r AcceptRequest) ([]byte, error) {
				request = &r
				return f.s.SignShare(r.Share, r.Grantee, r.Grant, time.Time{})
			}
			want, accepted := "", false
			switch name {
			case "proven":
				want, accepted = "Synthetic guest network", true
			case "none":
				proof, accepted = nil, true
			case "other-network":
				proof = f.s.cfg.Roster.NameProof(f.s.cfg.Keypair.Public, MaxNameRecords)
			case "forged":
				proof[0] = bytes.Clone(proof[0])
				proof[0][40] ^= 1
			case "too-many":
				proof = append(proof, proof[0], proof[0], proof[0], proof[0])
			}
			c, _, err := guestConnect(t, f, nil)
			if err != nil {
				t.Fatal(err)
			}
			invite := f.token(t, TokenInvite)
			signature := ed25519.Sign(f.private, inviteMessage("keywire invite v1", c.hash, f.g.cfg.Network))
			if name == "too-many" {
				// More records than the bound is a malformed request: the
				// Node resets the stream without decoding it.
				st, err := c.openServiceStream(testCtx(t), 4)
				if err != nil {
					t.Fatal(err)
				}
				if err := writeInviteFrame(st, &wirepb.InviteAccept{Invite: invite, Signature: signature, NameRecords: proof}); err != nil {
					t.Fatal(err)
				}
				if readInviteFrame(st, &wirepb.InviteAccepted{}) == nil || request != nil {
					t.Fatal("five name records answered")
				}
				return
			}
			status := redeemGuest(t, c, invite, signature, nil, proof...)
			if !accepted {
				if status != wirepb.InviteStatus_INVITE_STATUS_REFUSED || request != nil {
					t.Fatalf("status %v, request %+v", status, request)
				}
				return
			}
			if status != wirepb.InviteStatus_INVITE_STATUS_ACCEPTED || request.NetworkName != want {
				t.Fatalf("status %v, name %q", status, request.NetworkName)
			}
		})
	}
}

func TestGuestInviteNameProofHelper(t *testing.T) {
	f := newGuestFixture(t, time.Now())
	grantTest(t, f.g.cfg.Roster, f.signer, Grant{Kind: GrantNetwork, Name: "Synthetic guest network"})
	got := make(chan string, 2)
	f.app.accept = func(_ context.Context, r AcceptRequest) ([]byte, error) {
		got <- r.NetworkName
		return f.s.SignShare(r.Share, r.Grantee, r.Grant, time.Time{})
	}
	invite := encodeGuest(t, f.token(t, TokenInvite))
	proof := f.g.cfg.Roster.NameProof(f.g.cfg.Keypair.Public, MaxNameRecords)

	// An anonymous guest has no Network to name: its helper refuses before
	// the one attempt is spent, and a Node refuses records sent anyway.
	anon, _, err := guestConnect(t, f, nil, anonymousConfig(guestKey(80)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := anon.AcceptInvite(testCtx(t), invite, f.private, nil, proof); !errors.Is(err, ErrRefused) {
		t.Fatalf("anonymous with records: %v", err)
	}
	signature := ed25519.Sign(f.private, inviteMessage("keywire invite v1", anon.hash, [32]byte(guestKey(80).Public)))
	if status := redeemGuest(t, anon, f.token(t, TokenInvite), signature, nil, proof...); status != wirepb.InviteStatus_INVITE_STATUS_REFUSED {
		t.Fatalf("anonymous records: %v", status)
	}

	c, _, err := guestConnect(t, f, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.AcceptInvite(testCtx(t), invite, f.private, nil, make([][]byte, MaxNameRecords+1)); !errors.Is(err, ErrRefused) {
		t.Fatalf("over-limit records: %v", err)
	}
	if _, err := c.AcceptInvite(testCtx(t), invite, f.private, nil, proof); err != nil {
		t.Fatal(err)
	}
	if name := <-got; name != "Synthetic guest network" {
		t.Fatalf("name %q", name)
	}
	if len(got) != 0 {
		t.Fatal("anonymous redemption reached the application")
	}
}

func TestInviteNameRecordsCountedBeforeAllocation(t *testing.T) {
	records := make([][]byte, MaxNameRecords+1)
	for i := range records {
		records[i] = make([]byte, roster.MaxEnvelopeSize)
	}
	b, err := proto.Marshal(&wirepb.InviteAccept{NameRecords: records})
	if err != nil {
		t.Fatal(err)
	}
	var m wirepb.InviteAccept
	allocations := testing.AllocsPerRun(10, func() {
		if closedInvite.Unmarshal(b, &m) == nil {
			t.Fatal("five name records decoded")
		}
	})
	if allocations > 0 || m.NameRecords != nil {
		t.Fatalf("refused records allocated: %g", allocations)
	}
}
