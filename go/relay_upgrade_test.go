package keywire

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestRelayFallbackAndDirectUpgrade(t *testing.T) {
	for _, trigger := range []string{"timer", "network"} {
		t.Run(trigger, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, f, _, _ := relayFixture(t, RelayConfig{})
				// Only the target has paths, so this scheduler has one peer to attempt.
				signer := NewSigner([32]byte{102})
				grantTest(t, f.client.net.cfg.Roster, signer, Grant{Kind: GrantNode, Name: "Target", Endpoints: []string{"ws://target.example/ws"}, Relays: []string{"ws://relay.example/"}})
				ready := make(chan struct{})
				calls := make(chan string, 16)
				var available atomic.Bool
				var client *device
				var via *Conn
				opts := &peerOptions{rtc: noRTC, now: time.Now, random: func() float64 { return 0.5 }}
				opts.dial = func(ctx context.Context, _ string, key Key) (*Conn, error) {
					<-ready
					calls <- "direct"
					if !available.Load() {
						return nil, errors.New("synthetic offline endpoint")
					}
					c, _ := connectForwardTest(t, client, f.b)
					if c.Peer().Key != key {
						t.Error("wrong target")
					}
					return c, nil
				}
				opts.relay = func(ctx context.Context, _ string, _ NodeID) (*Conn, error) {
					calls <- "relay"
					return client.net.dialVia(ctx, via, f.b.kp.Public)
				}
				n, err := New(Config{App: testApp, Network: testNetwork, Keypair: f.client.kp, Roster: f.client.net.cfg.Roster, Limits: DefaultLimits(), peerOptions: opts})
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = n.Close() }()
				client = &device{kp: f.client.kp, net: n}
				via, _ = relayTestConnect(t, r, n)
				via.via = "ws://relay.example/"
				close(ready)
				synctest.Wait()
				if got := <-calls; got != "direct" {
					t.Fatal(got)
				}
				if got := <-calls; got != "relay" {
					t.Fatal(got)
				}
				old := n.primary(f.b.kp.Public)
				if old == nil || !old.Peer().Relayed {
					t.Fatal("did not fall back to relay")
				}
				st, err := old.OpenStream(testCtx(t))
				if err != nil {
					t.Fatal(err)
				}
				peer, err := acceptFrom(testCtx(t), f.b.net, f.client.kp.Public)
				if err != nil {
					t.Fatal(err)
				}
				incoming, err := peer.acceptStream(testCtx(t))
				if err != nil {
					t.Fatal(err)
				}
				// The relay coming up resets the schedule, which may try the
				// direct path once more while it is still offline.
				synctest.Wait()
				for len(calls) > 0 {
					if got := <-calls; got != "direct" {
						t.Fatal(got)
					}
				}
				// An open stream survives the path upgrade until it finishes.
				available.Store(true)
				if trigger == "network" {
					n.NetworkChanged()
				} else {
					time.Sleep(30 * time.Second)
				}
				synctest.Wait()
				if got := <-calls; got != "direct" {
					t.Fatal(got)
				}
				direct := n.primary(f.b.kp.Public)
				if direct == nil || direct.Peer().Forwarded {
					t.Fatal("direct path not preferred")
				}
				select {
				case <-old.Done():
					t.Fatal("upgrade dropped active stream")
				default:
				}
				marker := []byte("synthetic stream across upgrade")
				if _, err := st.Write(marker); err != nil {
					t.Fatal(err)
				}
				b := make([]byte, len(marker))
				if _, err := io.ReadFull(incoming, b); err != nil {
					t.Fatal(err)
				}
				st.Reset(CodeCancel)
				synctest.Wait()
				time.Sleep(100 * time.Millisecond)
				synctest.Wait()
				select {
				case <-old.Done():
				default:
					t.Fatal("idle relayed connection not closed")
				}
				if len(calls) != 0 {
					t.Fatal("unexpected extra attempts")
				}
			})
		})
	}
}
