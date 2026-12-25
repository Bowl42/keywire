package nodekit

import (
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

// A member that joins with Signing states its key; its statements verify
// at the Node, and one that joins without it has none.
func TestJoinMemberWithSigningKey(t *testing.T) {
	h := newHost(t, nil)
	for _, signing := range []bool{true, false} {
		secret := h.openInvite(t)
		go func() {
			if _, err := h.answer(testCtx(t), true); err != nil {
				t.Error(err)
			}
		}()
		m, err := JoinMember(testCtx(t), MemoryIdentity(), MemoryRosterStore(), JoinOptions{
			App: testApp, URL: h.url, Remote: h.node.Identity.Keypair.Public, Network: h.node.Identity.Network,
			Secret: secret, Self: Self{Name: "Synthetic member"}, Signing: signing,
		})
		if err != nil {
			t.Fatal(err)
		}
		st, err := m.SignStatement("doc.approve", []byte("v1"))
		if err != nil {
			t.Fatal(err)
		}
		peer, err := h.node.Roster.VerifyStatement(st, "doc.approve")
		if signing && (err != nil || peer.Key != m.Identity.Keypair.Public) {
			t.Fatalf("with a key: %+v %v", peer, err)
		}
		if !signing && err == nil {
			t.Fatal("a member without a key signed")
		}
	}
}

// Renewing a member, and keeping a temporary one, carries its signing key
// forward: without it, the member's statements would stop verifying.
func TestRenewalKeepsSigningKey(t *testing.T) {
	var clock atomicTime
	start := time.UnixMilli(1_800_000_000_000)
	clock.set(start)
	n, r := renewalNode(t, clock.get)
	seeds := map[keywire.Key]byte{{1}: 70, {2}: 71}
	for key, seed := range seeds {
		grant := keywire.Grant{Kind: keywire.GrantMember, Noise: key, Name: "Synthetic phone", Signing: keywire.NewSigner([32]byte{seed}).Public(), Expires: start.Add(20 * 24 * time.Hour)}
		if key == (keywire.Key{2}) {
			grant.Temporary, grant.Expires = true, start.Add(time.Hour)
		}
		if err := n.Roster.Grant(n.Identity.Signer(), grant); err != nil {
			t.Fatal(err)
		}
	}
	if kept, err := r.Keep(keywire.Key{2}); !kept || err != nil {
		t.Fatalf("did not keep: %v", err)
	}
	clock.set(start.Add(6 * 24 * time.Hour))
	if renewed, err := r.Renew(keywire.Key{1}); !renewed || err != nil {
		t.Fatalf("did not renew: %v", err)
	}
	for key, seed := range seeds {
		s := keywire.NewSigner([32]byte{seed})
		m := member(t, n, key)
		if m.SigningKey != s.Public() || m.ExpiresMs <= uint64(start.Add(20*24*time.Hour).UnixMilli()) {
			t.Fatalf("%s renewed without its key: %+v", key, m)
		}
		st, err := keywire.SignStatement(s, n.Identity.Network, "doc.approve", nil)
		if err != nil {
			t.Fatal(err)
		}
		if peer, err := n.Roster.VerifyStatement(st, "doc.approve"); err != nil || peer.Key != key {
			t.Fatalf("%s: %+v %v", key, peer, err)
		}
	}
}
