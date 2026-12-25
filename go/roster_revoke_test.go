package keywire

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
)

func TestRosterRevokeReachesConnectedMember(t *testing.T) {
	n := syncNetworks(t)
	c, remote := syncLink(t, n[0], n[1])
	grantTest(t, n[1].cfg.Roster, testSigner, Grant{Kind: GrantRevoke, Noise: n[0].cfg.Keypair.Public})
	for _, conn := range []*Conn{c, remote} {
		select {
		case <-conn.Done():
		case <-time.After(rosterRevokeTimeout + time.Second):
			t.Fatal("revoked connection did not close within the bound")
		}
	}
	if _, _, admitted := n[0].cfg.Roster.Admit(n[0].cfg.Keypair.Public); admitted {
		t.Fatal("member closed before receiving its revocation")
	}
}

func TestRosterRevokeGraceRefusesStreamsAndTimesOut(t *testing.T) {
	// Parallel: it spends its time waiting out timers.
	t.Parallel()
	n := syncNetworks(t)
	c, remote := syncLink(t, n[0], n[1])
	started := make(chan struct{}, 4)
	c.registerService(1, func(st *mux.Stream) {
		select {
		case started <- struct{}{}:
		default:
			st.Reset(CodeCancel)
		}
	})
	grantTest(t, n[1].cfg.Roster, testSigner, Grant{Kind: GrantRevoke, Noise: n[0].cfg.Keypair.Public})
	select {
	case <-started:
	case <-testCtx(t).Done():
		t.Fatal("final roster exchange did not start")
	}
	for _, service := range []byte{0, 2, 3} {
		st, err := c.openServiceStream(testCtx(t), service)
		if err != nil {
			t.Fatal(err)
		}
		requireReset(t, st)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := remote.AcceptStream(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("application accepted a stream during revocation: %v", err)
	}
	select {
	case <-remote.Done():
		t.Fatal("silent sync did not retain the grace period")
	default:
	}
	select {
	case <-c.Done():
	case <-time.After(rosterRevokeTimeout + time.Second):
		t.Fatal("silent peer extended the revocation grace period")
	}
}
