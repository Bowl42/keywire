package keywire

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
)

func TestNetworkChangedProbesConnectionsAndRelays(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newForwardDevice(t).net
		admitKey(t, n.cfg.Roster, Key{1})
		c, peer := latencyConn(t, n, Peer{Key: Key{1}, Role: RoleMember}, time.Millisecond, "")
		n.track(c, false)
		relay, server := latencyConn(t, n, Peer{}, time.Millisecond, "ws://relay.example/")
		relay.relay = true
		n.relays.mu.Lock()
		n.relays.entries[relay.via] = &relayEntry{conn: relay, refs: 1, idle: time.Now()}
		n.relays.mu.Unlock()
		settleLatency(time.Millisecond)
		peer.drop.Store(true)
		server.drop.Store(true)
		start := time.Now()
		n.NetworkChanged()
		synctest.Wait()
		time.Sleep(2999 * time.Millisecond)
		synctest.Wait()
		if c.Err() != nil || relay.Err() != nil {
			t.Fatal("probe closed connection early")
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		for _, conn := range []*Conn{c, relay} {
			if !errors.Is(conn.Err(), mux.ErrTimeout) {
				t.Fatalf("connection still alive after %v: %v", time.Since(start), conn.Err())
			}
		}
	})
}

func TestNewConnectionProbesDeadOlderConnection(t *testing.T) {
	for _, kind := range []string{"direct", "forwarded", "relayed"} {
		synctest.Test(t, func(t *testing.T) {
			n := newForwardDevice(t).net
			peer := Peer{Key: Key{2}, Role: RoleMember}
			admitKey(t, n.cfg.Roster, peer.Key)
			old, remote := latencyConn(t, n, peer, time.Millisecond, "")
			n.track(old, false)
			settleLatency(time.Millisecond)
			remote.drop.Store(true)
			peer.Forwarded = kind != "direct"
			peer.Relayed = kind == "relayed"
			newest, _ := latencyConn(t, n, peer, 0, "")
			n.track(newest, false)
			synctest.Wait()
			time.Sleep(3 * time.Second)
			synctest.Wait()
			if !errors.Is(old.Err(), mux.ErrTimeout) || newest.Err() != nil {
				t.Fatalf("old = %v, new = %v", old.Err(), newest.Err())
			}
			if got := n.primary(peer.Key); got != newest {
				t.Fatal("dead connection still preferred")
			}
		})
	}
}
