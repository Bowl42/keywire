package keywire

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPeerDialerConnectsForwardsAndRedialsInMemory(t *testing.T) {
	// Parallel: it spends its time waiting out timers.
	t.Parallel()
	a := newForwardDevice(t)
	r := a.net.cfg.Roster
	grantTest(t, r, testSigner, Grant{Kind: GrantOwnerAdd, Signing: testSigner.Public(), Noise: a.kp.Public, Name: "A"})
	grantTest(t, r, testSigner, Grant{Kind: GrantNode, Name: "A", Endpoints: []string{"ws://a.test/ws"}})
	bKey, _ := GenerateKeypair()
	bSigner := NewSigner([32]byte{78})
	grantTest(t, r, testSigner, Grant{Kind: GrantOwnerAdd, Signing: bSigner.Public(), Noise: bKey.Public, Name: "B"})
	bRoster, err := OpenRoster(testNetwork, MemoryRosterStore(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bRoster.Apply(r.Records()); err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	var b *Network
	opts := &peerOptions{rtc: noRTC, now: time.Now, random: func() float64 { return 0.5 }, dial: func(ctx context.Context, endpoint string, remote Key) (*Conn, error) {
		<-ready
		if endpoint != "ws://a.test/ws" || remote != a.kp.Public {
			return nil, errors.New("unexpected peer endpoint or key")
		}
		local, accepted := connectForwardTest(t, &device{kp: bKey, net: b}, a)
		if local == nil {
			return nil, ErrClosed
		}
		_ = accepted
		return local, nil
	}}
	b, err = New(Config{App: testApp, Network: testNetwork, Keypair: bKey, Signer: bSigner, Roster: bRoster, Limits: DefaultLimits(), peerOptions: opts})
	if err != nil {
		t.Fatal(err)
	}
	close(ready)
	defer func() { _ = b.Close() }()
	ab, err := a.net.acceptConn(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	waitRoster(t, func() bool { return b.directNode(a.kp.Public) != nil })
	ba := b.directNode(a.kp.Public)
	admitKey(t, r, Key{79})
	grantTest(t, bRoster, bSigner, Grant{Kind: GrantMember, Noise: Key{80}, Name: "B device", Expires: time.Now().Add(time.Hour)})
	waitRoster(t, func() bool { _, _, atA := r.Admit(Key{80}); _, _, atB := bRoster.Admit(Key{79}); return atA && atB })
	for _, direction := range []struct{ from, to *device }{
		{a, &device{kp: bKey, net: b}},
		{&device{kp: bKey, net: b}, a},
	} {
		memberKey, _ := GenerateKeypair()
		memberRoster, err := OpenRoster(testNetwork, MemoryRosterStore(), time.Now)
		if err != nil {
			t.Fatal(err)
		}
		memberNetwork, err := New(Config{App: testApp, Network: testNetwork, Keypair: memberKey, Roster: memberRoster, Limits: DefaultLimits()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = memberNetwork.Close() })
		member := &device{kp: memberKey, net: memberNetwork}
		admitKey(t, r, member.kp.Public)
		if _, err := member.net.cfg.Roster.Apply(r.Records()); err != nil {
			t.Fatal(err)
		}
		// The direct handshake in this fixture carries no credentials.
		if _, err := bRoster.Apply(r.Records()); err != nil {
			t.Fatal(err)
		}
		via, _ := connectForwardTest(t, member, direction.from)
		forwarded, err := member.net.dialVia(testCtx(t), via, direction.to.kp.Public)
		if err != nil {
			t.Fatal(err)
		}
		incoming, err := acceptFrom(testCtx(t), direction.to.net, member.kp.Public)
		if err != nil {
			t.Fatal(err)
		}
		peerEcho(t, forwarded, incoming)
		_ = forwarded.Close()
	}
	_ = ab.Close()
	replacement, err := acceptFrom(testCtx(t), a.net, bKey.Public)
	if err != nil {
		t.Fatal(err)
	}
	if replacement == ab {
		t.Fatal("connection was not replaced")
	}
	waitRoster(t, func() bool { c := b.directNode(a.kp.Public); return c != nil && c != ba })
}
