package keywire

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

func TestForwardOverOutgoingCarrier(t *testing.T) {
	f := newForwardFixture(t, nil)
	_ = f.ab.Close()
	waitForwardClosed(t, f.ab, f.ba)
	f.ab, f.ba = connectForwardTest(t, f.a, f.b)
	f.dial(t)
}

func TestForwardCredentialsAdmitUnknownMember(t *testing.T) {
	f := newForwardFixture(t, nil)
	// The owners a and b sync their rosters over their connection, at
	// once and again on every change: b would learn the new member from a
	// before its credential could show anything. Holding b's sync slots
	// waits out any exchange in flight and refuses the rest.
	holdRosterSync(t, f.ba)
	fresh := newForwardDevice(t)
	admitKey(t, f.a.net.cfg.Roster, fresh.kp.Public)
	if _, err := fresh.net.cfg.Roster.Apply(f.a.net.cfg.Roster.Records()); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := f.b.net.cfg.Roster.Admit(fresh.kp.Public); ok {
		t.Fatal("target already knows the new member")
	}
	via, _ := connectForwardTest(t, fresh, f.a)
	if _, err := fresh.net.dialVia(testCtx(t), via, f.b.kp.Public); err != nil {
		t.Fatal(err)
	}
	peer, err := acceptFrom(testCtx(t), f.b.net, fresh.kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	if peer.Peer().Key != fresh.kp.Public || peer.Peer().Role != RoleMember || !peer.Peer().Forwarded {
		t.Fatalf("credential identity: %+v", peer.Peer())
	}
	if _, _, ok := f.b.net.cfg.Roster.Admit(fresh.kp.Public); !ok {
		t.Fatal("target did not retain the credential")
	}
}

// holdRosterSync takes every roster sync slot of c until the test ends,
// so c neither starts nor serves an exchange.
func holdRosterSync(t *testing.T, c *Conn) {
	t.Helper()
	for range cap(c.sync.slots) {
		select {
		case c.sync.slots <- struct{}{}:
		case <-testCtx(t).Done():
			t.Fatal("roster sync did not finish")
		}
	}
	t.Cleanup(func() {
		for range cap(c.sync.slots) {
			<-c.sync.slots
		}
	})
}

func TestForwardDialCancellation(t *testing.T) {
	for _, status := range []bool{false, true} {
		t.Run(map[bool]string{false: "status", true: "handshake"}[status], func(t *testing.T) {
			f := newForwardFixture(t, nil)
			incoming := make(chan *mux.Stream, 1)
			f.requester.registerService(2, func(st *mux.Stream) { incoming <- st })
			ctx, cancel := context.WithCancel(testCtx(t))
			defer cancel()
			result := make(chan error, 1)
			go func() {
				_, err := f.client.net.dialVia(ctx, f.via, f.b.kp.Public)
				result <- err
			}()
			st := <-incoming
			var target Key
			if _, err := io.ReadFull(st, target[:]); err != nil {
				t.Fatal(err)
			}
			if status {
				if _, err := st.Write([]byte{byte(wirepb.ForwardStatus_FORWARD_STATUS_OK)}); err != nil {
					t.Fatal(err)
				}
				if _, err := newFramedStream(st).ReadInto(testCtx(t), nil); err != nil {
					t.Fatal(err)
				}
			}
			cancel()
			select {
			case err := <-result:
				if err == nil {
					t.Fatal("cancelled dial succeeded")
				}
			case <-testCtx(t).Done():
				t.Fatal("cancelled dial did not finish")
			}
			expectForwardReset(t, st)
		})
	}
}

func TestForwardSlotsReleasedAfterReset(t *testing.T) {
	f := newForwardFixture(t, nil)
	for range forwardsPerConn {
		st := rawForward(t, f.via, f.b.kp.Public, wirepb.ForwardStatus_FORWARD_STATUS_OK)
		st.Reset(CodeCancel)
	}
	waitForwardIdle(t, f.a.net)
	c, peer := f.dial(t)
	_ = c.Close()
	waitForwardClosed(t, peer)
	waitForwardIdle(t, f.a.net)
}

func waitForwardIdle(t *testing.T, n *Network) {
	t.Helper()
	ctx := testCtx(t)
	for n.forward.active.Load() != 0 {
		select {
		case <-ctx.Done():
			t.Fatal("forward pipe retained its slot")
		case <-time.After(time.Millisecond):
		}
	}
}
