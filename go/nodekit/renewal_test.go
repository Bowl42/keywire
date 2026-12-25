package nodekit

import (
	"bytes"
	"context"
	"testing"
	"testing/synctest"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

func renewalNode(t *testing.T, now func() time.Time) (*Node, *Renewal) {
	t.Helper()
	n, err := Open(MemoryIdentity(), MemoryRosterStore(), Self{Name: "Synthetic Node"}, now)
	if err != nil {
		t.Fatal(err)
	}
	return n, &Renewal{Roster: n.Roster, Signer: n.Identity.Signer(), Now: now}
}

func member(t *testing.T, n *Node, key keywire.Key) keywire.Member {
	t.Helper()
	for _, m := range n.Roster.Members() {
		if m.Key == key {
			return m
		}
	}
	t.Fatal("not a member")
	return keywire.Member{}
}

func TestRenewalRenewsMembersDueOncePerInterval(t *testing.T) {
	var clock atomicTime
	clock.set(time.UnixMilli(1_800_000_000_000))
	n, r := renewalNode(t, clock.get)
	key := keywire.Key{1}
	grant := keywire.Grant{Kind: keywire.GrantMember, Noise: key, Name: "Synthetic phone", Meta: []byte{4}, App: "example.chat", Expires: clock.get().Add(20 * 24 * time.Hour)}
	if err := n.Roster.Grant(n.Identity.Signer(), grant); err != nil {
		t.Fatal(err)
	}
	if renewed, err := r.Renew(key); renewed || err != nil {
		t.Fatal("renewed a member not due")
	}
	clock.set(clock.get().Add(6 * 24 * time.Hour))
	if renewed, err := r.Renew(key); !renewed || err != nil {
		t.Fatalf("did not renew a member due: %v", err)
	}
	m := member(t, n, key)
	if m.ExpiresMs != uint64(clock.get().Add(DefaultMemberLifetime).UnixMilli()) || m.Name != "Synthetic phone" || !bytes.Equal(m.Meta, []byte{4}) || m.Temporary || m.App != "example.chat" {
		t.Fatalf("renewed %+v", m)
	}
	r.RenewBefore = 31 * 24 * time.Hour
	clock.set(clock.get().Add(time.Hour))
	if renewed, _ := r.Renew(key); renewed {
		t.Fatal("renewed twice within Every")
	}
	clock.set(clock.get().Add(DefaultRenewEvery))
	if renewed, _ := r.Renew(key); !renewed {
		t.Fatal("did not renew after Every")
	}
	if renewed, _ := r.Renew(keywire.Key{2}); renewed {
		t.Fatal("renewed a key that is no member")
	}
}

func TestRenewalKeepsTemporaryMembersADayFromTheirLatestUse(t *testing.T) {
	var clock atomicTime
	clock.set(time.UnixMilli(1_800_000_000_000))
	n, r := renewalNode(t, clock.get)
	key := keywire.Key{1}
	if err := n.Roster.Grant(n.Identity.Signer(), keywire.Grant{Kind: keywire.GrantMember, Noise: key, Name: "Synthetic guest", Expires: clock.get().Add(keywire.TemporaryMember), Temporary: true}); err != nil {
		t.Fatal(err)
	}
	if renewed, _ := r.Renew(key); renewed {
		t.Fatal("renewed a temporary member just let in")
	}
	clock.set(clock.get().Add(2 * time.Hour))
	if renewed, err := r.Renew(key); !renewed || err != nil {
		t.Fatalf("did not keep a temporary member in use: %v", err)
	}
	if m := member(t, n, key); !m.Temporary || m.ExpiresMs != uint64(clock.get().Add(keywire.TemporaryMember).UnixMilli()) {
		t.Fatalf("kept %+v", m)
	}
	if kept, err := r.Keep(key); !kept || err != nil {
		t.Fatalf("keep: %v", err)
	}
	if m := member(t, n, key); m.Temporary || m.ExpiresMs != uint64(clock.get().Add(DefaultMemberLifetime).UnixMilli()) {
		t.Fatalf("kept for good %+v", m)
	}
	if kept, _ := r.Keep(key); kept {
		t.Fatal("kept a member that is not temporary")
	}
}

func TestRenewalRunRenewsConnectedMembers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, r := renewalNode(t, time.Now)
		for _, key := range []keywire.Key{{1}, {2}} {
			if err := n.Roster.Grant(n.Identity.Signer(), keywire.Grant{Kind: keywire.GrantMember, Noise: key, Name: "Synthetic", Expires: time.Now().Add(2 * time.Hour)}); err != nil {
				t.Fatal(err)
			}
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.Run(ctx, func(k keywire.Key) bool { return k == keywire.Key{1} }, func(err error) { t.Error(err) })
		}()
		time.Sleep(DefaultTemporaryEvery)
		synctest.Wait()
		cancel()
		<-done
		if member(t, n, keywire.Key{1}).ExpiresMs <= uint64(time.Now().Add(2*time.Hour).UnixMilli()) {
			t.Fatal("a connected member was not renewed")
		}
		if member(t, n, keywire.Key{2}).ExpiresMs > uint64(time.Now().Add(time.Hour).UnixMilli()) {
			t.Fatal("a member not connected was renewed")
		}
	})
}
