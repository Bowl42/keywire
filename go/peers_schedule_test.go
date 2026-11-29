package keywire

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestPeerDialerSchedulesRoundsAndCancels(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := make(chan string, 16)
		var block atomic.Bool
		roster := networkRoster(t, testNetwork)
		endpoints := []string{"ws://first.test/ws", "wss://second.test/ws"}
		grantTest(t, roster, testSigner, Grant{Kind: GrantNode, Name: "Peer", Endpoints: endpoints})
		key, _ := GenerateKeypair()
		opts := &peerOptions{rtc: noRTC, now: time.Now, random: func() float64 { return 0.5 }, dial: func(ctx context.Context, endpoint string, remote Key) (*Conn, error) {
			calls <- endpoint
			if remote != (Key{99}) {
				return nil, errors.New("wrong remote key")
			}
			if block.Load() {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return nil, errors.New("synthetic unavailable endpoint")
		}}
		n, err := New(Config{App: testApp, Network: testNetwork, Keypair: key, Roster: roster, Limits: DefaultLimits(), peerOptions: opts})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = n.Close() }()
		// A round tries every endpoint at once.
		assertRound := func() {
			t.Helper()
			seen := map[string]bool{}
			for range endpoints {
				select {
				case got := <-calls:
					seen[got] = true
				default:
					t.Fatal("missing dial")
				}
			}
			if !seen[endpoints[0]] || !seen[endpoints[1]] || len(calls) != 0 {
				t.Fatalf("round dialed %v and %d more", seen, len(calls))
			}
		}
		synctest.Wait()
		assertRound()
		time.Sleep(1999 * time.Millisecond)
		synctest.Wait()
		if len(calls) != 0 {
			t.Fatal("retried before backoff")
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		assertRound()
		// A roster notification resets the pending four-second retry immediately.
		block.Store(true)
		grantTest(t, roster, testSigner, Grant{Kind: GrantMember, Noise: Key{77}, Name: "Device", Expires: time.Now().Add(time.Hour)})
		synctest.Wait()
		assertRound()
		// Attempts that never answer end at their own timeout.
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if len(calls) != 0 {
			t.Fatal("retried before backoff")
		}
		// Closing cancels the active endpoint and joins the worker and scheduler.
		if err := n.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-n.peers.done:
		default:
			t.Fatal("dialer remained running")
		}
		if len(calls) != 0 {
			t.Fatal("dialed after close")
		}
	})
}
