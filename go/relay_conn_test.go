package keywire

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
)

func TestConnUsesRelayAfterDirectAndForwardersFail(t *testing.T) {
	r, f, _, _ := relayFixture(t, RelayConfig{})
	_ = f.ab.Close()
	waitForwardClosed(t, f.ab, f.ba)
	grantTest(t, f.client.net.cfg.Roster, NewSigner([32]byte{102}), Grant{Kind: GrantNode, Name: "Target", Endpoints: []string{"ws://target.example/"}, Relays: []string{"ws://relay.example/"}})
	var direct, relays atomic.Int32
	f.client.net.cfg.peerOptions = &peerOptions{rtc: noRTC, dial: func(context.Context, string, Key) (*Conn, error) {
		direct.Add(1)
		return nil, errors.New("synthetic endpoint unavailable")
	}}
	f.client.net.cfg.relayDial = func(context.Context, string) (*Conn, error) {
		relays.Add(1)
		if direct.Load() != 1 {
			t.Error("relay tried before direct")
		}
		c, _ := relayTestConnect(t, r, f.client.net)
		return c, nil
	}
	node := nodeOf(f.client.net, f.b.kp.Public)
	c, err := f.client.net.conn(testCtx(t), node)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Peer().Relayed || direct.Load() != 1 || relays.Load() != 1 {
		t.Fatal("relay fallback not used")
	}
	again, err := f.client.net.conn(testCtx(t), node)
	if err != nil || again != c || direct.Load() != 1 || relays.Load() != 1 {
		t.Fatal("live connection not reused", err)
	}
}

func TestConnDirectSuccessSkipsRelay(t *testing.T) {
	_, f, _, _ := relayFixture(t, RelayConfig{})
	grantTest(t, f.client.net.cfg.Roster, NewSigner([32]byte{102}), Grant{Kind: GrantNode, Name: "Target", Endpoints: []string{"ws://target.example/"}, Relays: []string{"ws://relay.example/"}})
	f.client.net.cfg.peerOptions = &peerOptions{rtc: noRTC, dial: func(context.Context, string, Key) (*Conn, error) {
		c, _ := connectForwardTest(t, f.client, f.b)
		return c, nil
	}}
	f.client.net.cfg.relayDial = func(context.Context, string) (*Conn, error) {
		t.Error("dialed relay after direct success")
		return nil, errors.New("unexpected relay")
	}
	c, err := f.client.net.conn(testCtx(t), nodeOf(f.client.net, f.b.kp.Public))
	if err != nil {
		t.Fatal(err)
	}
	if c.Peer().Forwarded {
		t.Fatal("direct connection not chosen")
	}
}
