package keywire

import (
	"testing"
	"testing/synctest"
	"time"
)

// A relay path whose round trip is 3.6 s, between the 2 s keepalive and the
// 4 s heartbeat deadline, keeps reporting fresh samples and no misses through
// RelayCandidates.
func TestRelayCandidatesSampleASlowPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, key := probeTarget(t)
		peer := n.cfg.Roster.peer(key)
		peer.Relayed, peer.Forwarded = true, true
		const rtt = 3600 * time.Millisecond
		c, _ := latencyConnWith(t, n, peer, func() time.Duration { return rtt }, probeA)
		c.id, c.hash, c.features, c.dialer = 1, []byte{1}, featureAlternates|featureManaged, true
		if n.track(c, false) == nil {
			t.Fatal("not tracked")
		}
		candidate := func() RelayCandidate {
			t.Helper()
			synctest.Wait()
			paths := n.RelayCandidates(key)
			if len(paths) != 1 {
				t.Fatalf("%d candidates", len(paths))
			}
			return paths[0]
		}
		time.Sleep(20 * time.Second)
		first := candidate()
		if first.Samples < 5 || first.RTT != rtt || first.Missed != 0 {
			t.Fatalf("after 20 s: %+v", first)
		}
		time.Sleep(10 * time.Second)
		next := candidate()
		if next.Samples < first.Samples+4 || next.RTT != rtt || next.Missed != 0 {
			t.Fatalf("after 30 s: %+v, before %+v", next, first)
		}
	})
}
