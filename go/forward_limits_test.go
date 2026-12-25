package keywire

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

func expectForwardReset(t *testing.T, st *mux.Stream) {
	t.Helper()
	ctx := testCtx(t)
	stop := context.AfterFunc(ctx, func() { st.Reset(CodeCancel) })
	defer stop()
	var b [1]byte
	_, err := st.Read(b[:])
	if reset, ok := err.(*ResetError); !ok || !reset.Remote {
		t.Fatalf("expected remote reset, got %v", err)
	}
}

func TestForwardBusyPerConnection(t *testing.T) {
	f := newForwardFixture(t, nil)
	for range forwardsPerConn {
		rawForward(t, f.via, f.b.kp.Public, wirepb.ForwardStatus_FORWARD_STATUS_OK)
	}
	rawForward(t, f.via, f.b.kp.Public, wirepb.ForwardStatus_FORWARD_STATUS_BUSY)
}

func TestForwardBusyPerNetwork(t *testing.T) {
	f := newForwardFixture(t, nil)
	targets := []Key{f.b.kp.Public}
	for i := range 2 {
		d := newForwardDevice(t)
		grantTest(t, f.a.net.cfg.Roster, testSigner, Grant{Kind: GrantOwnerAdd, Signing: NewSigner([32]byte{byte(110 + i)}).Public(), Noise: d.kp.Public, Name: "Node"})
		if _, err := d.net.cfg.Roster.Apply(f.a.net.cfg.Roster.Records()); err != nil {
			t.Fatal(err)
		}
		connectForwardTest(t, d, f.a)
		targets = append(targets, d.kp.Public)
	}
	// Each device has a connection of its own: one device's connections
	// replace each other.
	for i := range forwardsPerNode / forwardsPerConn {
		d := newForwardDevice(t)
		admitKey(t, f.a.net.cfg.Roster, d.kp.Public)
		if _, err := d.net.cfg.Roster.Apply(f.a.net.cfg.Roster.Records()); err != nil {
			t.Fatal(err)
		}
		via, _ := connectForwardTest(t, d, f.a)
		for j := range forwardsPerConn {
			rawForward(t, via, targets[(i*forwardsPerConn+j)%len(targets)], wirepb.ForwardStatus_FORWARD_STATUS_OK)
		}
	}
	rawForward(t, f.via, f.b.kp.Public, wirepb.ForwardStatus_FORWARD_STATUS_BUSY)
}

func TestForwardedAdmission(t *testing.T) {
	t.Run("member carrier", func(t *testing.T) {
		f := newForwardFixture(t, nil)
		via, _ := connectForwardTest(t, f.client, f.b)
		st, err := via.openServiceStream(testCtx(t), 3)
		if err != nil {
			t.Fatal(err)
		}
		expectForwardReset(t, st)
	})
	t.Run("forwarded owner carrier", func(t *testing.T) {
		f := newForwardFixture(t, nil)
		for _, d := range []*device{f.a, f.b, f.client} {
			grantTest(t, d.net.cfg.Roster, testSigner, Grant{Kind: GrantOwnerAdd, Signing: NewSigner([32]byte{113}).Public(), Noise: f.client.kp.Public, Name: "Owner"})
		}
		c, peer := f.dial(t)
		if peer.Peer().Role != RoleOwner {
			t.Fatal("requester is not an owner")
		}
		st, err := c.openServiceStream(testCtx(t), 3)
		if err != nil {
			t.Fatal(err)
		}
		expectForwardReset(t, st)
	})
	for _, pattern := range []byte{patternPair, 99} {
		t.Run("unsupported handshake", func(t *testing.T) {
			f := newForwardFixture(t, nil)
			st, err := f.ab.openServiceStream(testCtx(t), 3)
			if err != nil {
				t.Fatal(err)
			}
			if err := newFramedStream(st).Write(testCtx(t), []byte{wireVersion, pattern}); err != nil {
				t.Fatal(err)
			}
			expectForwardReset(t, st)
		})
	}
}

func TestForwardedLimitIncludesHandshakes(t *testing.T) {
	f := newForwardFixture(t, nil)
	ctx := testCtx(t)
	for range forwardedPerConn - 1 {
		st, err := f.ab.openServiceStream(ctx, 3)
		if err != nil {
			t.Fatal(err)
		}
		path := newFramedStream(st)
		key, err := GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		admitKey(t, f.b.net.cfg.Roster, key.Public)
		hs, err := dialHandshake(ctx, path, testApp, testNetwork, key, f.b.kp.Public, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		c := newConn(path, hs, Peer{Key: f.b.kp.Public, Forwarded: true}, true, DefaultLimits(), nil)
		t.Cleanup(func() { _ = c.Close() })
		if _, err := f.b.net.acceptConn(ctx); err != nil {
			t.Fatal(err)
		}
	}
	idle, err := f.ab.openServiceStream(ctx, 3)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { idle.Reset(CodeCancel) })
	// Wait for the last stream to occupy its handshake slot.
	for len(f.b.net.pending) == 0 {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
	over, err := f.ab.openServiceStream(ctx, 3)
	if err != nil {
		t.Fatal(err)
	}
	expectForwardReset(t, over)
}

func TestForwardedPendingLimit(t *testing.T) {
	f := newForwardFixture(t, nil)
	for range cap(f.b.net.pending) {
		f.b.net.pending <- struct{}{}
	}
	defer func() {
		for range cap(f.b.net.pending) {
			<-f.b.net.pending
		}
	}()
	st, err := f.ab.openServiceStream(testCtx(t), 3)
	if err != nil {
		t.Fatal(err)
	}
	expectForwardReset(t, st)
}

func TestForwardTargetTimeoutAndTruncation(t *testing.T) {
	// Parallel: it spends its time waiting out timers.
	t.Parallel()
	for _, truncated := range []bool{true, false} {
		t.Run(map[bool]string{true: "truncated", false: "slow"}[truncated], func(t *testing.T) {
			f := newForwardFixture(t, nil)
			st, err := f.via.openServiceStream(testCtx(t), 2)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := st.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			if truncated {
				_ = st.CloseWrite()
			}
			ctx, cancel := context.WithTimeout(t.Context(), serviceTimeout+time.Second)
			defer cancel()
			stop := context.AfterFunc(ctx, func() { st.Reset(CodeCancel) })
			defer stop()
			var b [1]byte
			if _, err := io.ReadFull(st, b[:]); err == nil {
				t.Fatal("invalid target received a status")
			} else if reset, ok := err.(*ResetError); !ok || !reset.Remote {
				t.Fatalf("expected remote reset: %v", err)
			}
		})
	}
}
