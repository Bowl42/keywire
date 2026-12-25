package keywire

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/openvandra/keywire/go/internal/roster"
)

// A grant lapsing changes no record, yet ends the member's connections.
func TestMembersLeaveOnceTheirGrantLapses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newForwardDevice(t).net
		key := Key{7}
		grantTest(t, n.cfg.Roster, testSigner, Grant{Kind: GrantMember, Noise: key, Name: "Phone", Expires: time.Now().Add(time.Hour)})
		c, _ := latencyConn(t, n, Peer{Key: key, Role: RoleMember}, time.Millisecond, "")
		n.track(c, true)
		time.Sleep(time.Hour)
		synctest.Wait()
		if c.Err() != nil {
			t.Fatal("closed before the grant lapsed")
		}
		time.Sleep(roster.MemberGrace + admissionCheck)
		synctest.Wait()
		time.Sleep(rosterRevokeTimeout)
		synctest.Wait()
		if c.Err() == nil {
			t.Fatal("a member whose grant lapsed stayed connected")
		}
	})
}
