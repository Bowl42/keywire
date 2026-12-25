package keywire

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

// lowerRevoke is a revoke of key by signer with a seq as low as there is,
// from 1 up, whose record id is lower than than's.
func lowerRevoke(t *testing.T, signer Signer, network NetworkID, domain Domain, key Key, than []byte) []byte {
	t.Helper()
	id := sha256.Sum256(than)
	for seq := uint64(1); seq < 100000; seq++ {
		env, err := roster.Sign(signer.private, [32]byte(network), &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_REVOKE, Seq: seq, SubjectNoiseKey: key[:]}, domain)
		if err != nil {
			t.Fatal(err)
		}
		if other := sha256.Sum256(env); bytes.Compare(other[:], id[:]) < 0 {
			return env
		}
	}
	t.Fatal("no revoke with a lower record id")
	return nil
}

// TestGuestRevocationOlderRevoke: a guest its Network revoked stays out when
// an owner of that Network, also one since removed, signs another revoke of
// its key with an older seq: pushed as it is, or by a device whose roster
// synced it and which pushes what that then holds.
func TestGuestRevocationOlderRevoke(t *testing.T) {
	for _, removed := range []bool{false, true} {
		for _, synced := range []bool{false, true} {
			t.Run(fmt.Sprintf("removed=%v/synced=%v", removed, synced), func(t *testing.T) {
				f := newRevFixture(t)
				g := newGuestNet(t, 30)
				second := NewSigner([32]byte{40})
				grantTest(t, g.base, g.genesis, Grant{Kind: GrantOwnerAdd, Signing: second.Public(), Noise: guestKey(40).Public, Node: NodeID{40}, Name: "Second owner"})
				a, b := g.device(t, 31), g.device(t, 32)
				if removed {
					grantTest(t, g.base, g.genesis, Grant{Kind: GrantOwnerRemove, Signing: second.Public()})
				}
				key := a.cfg.Keypair.Public
				revoke := g.revoke(t, key)
				g.sync(t, b.cfg.Roster)
				c := f.rawDial(b)
				push := func(records [][]byte) {
					t.Helper()
					if err := rawPush(t, c, revocationFrame(t, records...)); err != nil {
						t.Fatalf("the push was refused: %v", err)
					}
				}
				push(b.cfg.Roster.revocations(true))
				if _, err := f.dial(a); err == nil {
					t.Fatal("a revoked guest got in")
				}

				older := lowerRevoke(t, second, g.id, g.base.domain, key, revoke)
				if synced {
					if _, err := b.cfg.Roster.Apply([][]byte{older}); err != nil {
						t.Fatal(err)
					}
					if _, _, ok := b.cfg.Roster.Admit(key); ok {
						t.Error("the revoked device is admitted in its own Network")
					}
					push(b.cfg.Roster.revocations(true))
				} else {
					push([][]byte{older})
				}
				if records, _ := f.store.records(t, g.id); !holds(records, revoke) {
					t.Error("the guest roster lost the revoke")
				}
				if _, err := f.dial(a); err == nil {
					t.Error("the revoked guest got in after an older revoke of its key")
				}
			})
		}
	}
}
