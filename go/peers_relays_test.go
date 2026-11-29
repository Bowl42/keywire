package keywire

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestIndirectRoundsTakeRelaysInTurn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kp, err := GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		// Passive until the peer loop below, with its dialers, starts.
		n, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: networkRoster(t, testNetwork), Limits: DefaultLimits(), Passive: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close() })
		key := Key{9}
		signer := NewSigner([32]byte{9})
		grantTest(t, n.cfg.Roster, testSigner, Grant{Kind: GrantOwnerAdd, Signing: signer.Public(), Noise: key, Node: NodeID{9}, Name: "Target"})
		urls := []string{"ws://first.example/", "ws://second.example/"}
		grantTest(t, n.cfg.Roster, signer, Grant{Kind: GrantNode, Name: "Target", Relays: urls})
		attempts := make(chan string, 8)
		n.cfg.Passive = false
		n.cfg.peerOptions = &peerOptions{rtc: noRTC,
			now: time.Now, random: func() float64 { return 0.5 },
			dial: func(context.Context, string, Key) (*Conn, error) {
				return nil, errors.New("synthetic unreachable endpoint")
			},
			relay: func(_ context.Context, url string, _ NodeID) (*Conn, error) {
				attempts <- url
				return nil, errors.New("synthetic unreachable relay")
			},
		}
		n.initPeers()
		go n.dialPeers()
		var got []string
		for len(got) < 3 {
			time.Sleep(time.Minute)
			synctest.Wait()
			for len(attempts) > 0 {
				got = append(got, <-attempts)
			}
		}
		// A dead first relay does not keep the second from being tried.
		if got[0] != urls[0] || got[1] != urls[1] || got[2] != urls[0] {
			t.Fatalf("relays tried %v", got)
		}
	})
}
