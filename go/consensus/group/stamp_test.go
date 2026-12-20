package group

import (
	"testing"
	"time"
)

// A stamp a follower receives is as old as the leader said plus the
// round trip, never made new by arriving.
func TestAReceivedStampKeepsItsAge(t *testing.T) {
	n := threeMembers(t, false)
	ld := n.ready()
	f := n.nodes[others(n, ld.cfg.Self)[0]]
	f.mu.Lock()
	asked := n.now - time.Second
	f.gotStamp(ld.cfg.Self, stampMsg{T: asked, Age: 50 * time.Minute, Epoch: f.m.Epoch(), Index: f.m.Applied()})
	f.mu.Unlock()
	if age, ok := f.StampAge(); !ok || age < 50*time.Minute+time.Second {
		t.Fatalf("a stamp 50 min old when sent is %v old on arrival (%v)", age, ok)
	}
}
