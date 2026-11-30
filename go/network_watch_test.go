package keywire

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestSilentPathToANodeIsLeftWithinSeconds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newForwardDevice(t).net
		peer := Peer{Key: Key{7}, Role: RoleOwner}
		grantTest(t, n.cfg.Roster, testSigner, Grant{Kind: GrantOwnerAdd, Signing: NewSigner([32]byte{7}).Public(), Noise: peer.Key, Node: NodeID{7}, Name: "Node"})
		direct, remote := latencyConn(t, n, peer, time.Millisecond, "")
		n.track(direct, false)
		settleLatency(time.Millisecond)
		silence := func() {
			remote.drop.Store(true)
			time.Sleep(suspectAfter + nodeKeepAlive)
			synctest.Wait()
		}
		silence()
		if n.primary(peer.Key) != nil || direct.Err() != nil {
			t.Fatal("a silent path was still used, or was closed before another was made")
		}
		remote.drop.Store(false)
		time.Sleep(nodeKeepAlive + time.Millisecond)
		synctest.Wait()
		if n.primary(peer.Key) != direct {
			t.Fatal("a path that answers again was not used again")
		}
		silence()
		peer.Forwarded, peer.Relayed = true, true
		relayed, _ := latencyConn(t, n, peer, time.Millisecond, "ws://relay.example/")
		n.track(relayed, false)
		settleLatency(probeTimeout)
		if n.primary(peer.Key) != relayed || direct.Err() == nil {
			t.Fatal("the new path was not used, or the silent one stayed open")
		}
	})
}
