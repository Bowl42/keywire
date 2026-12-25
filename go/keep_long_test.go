package keywire

import (
	"context"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
)

func TestKeptIdleTimeoutDefaults(t *testing.T) {
	if d := DefaultLimits(); d.KeptIdleTimeout != time.Hour || d.IdleTimeout != 45*time.Second {
		t.Fatalf("defaults: kept %v, idle %v", d.KeptIdleTimeout, d.IdleTimeout)
	}
	var l Limits
	if err := l.normalize(); err != nil || l.KeptIdleTimeout != time.Hour {
		t.Fatalf("zero KeptIdleTimeout: %v, %v", l.KeptIdleTimeout, err)
	}
	l = Limits{KeptIdleTimeout: 30 * time.Second}
	if l.normalize() == nil {
		t.Fatal("KeptIdleTimeout shorter than IdleTimeout accepted")
	}
	l = Limits{KeptIdleTimeout: -time.Second}
	if l.normalize() == nil {
		t.Fatal("negative KeptIdleTimeout accepted")
	}
	c := RelayConfig{}
	if err := c.defaults(); err != nil || c.KeptIdleTimeout != time.Hour {
		t.Fatalf("relay default: %v, %v", c.KeptIdleTimeout, err)
	}
	c = RelayConfig{KeptIdleTimeout: time.Second}
	if c.defaults() == nil {
		t.Fatal("relay KeptIdleTimeout shorter than 45 s accepted")
	}
}

// TestLiveRelayedStreamSurvivesLongSilence streams an answer from a Node to
// a device through a relay while the Node's relay path delivers nothing
// either way for 3 min, far past the 45 s idle timeout: not the Node, the
// relay nor the device may end the connection for it, and once the path
// comes back the answer goes on to its end. A connection carrying nothing
// that matters still ends for the same silence.
func TestLiveRelayedStreamSurvivesLongSilence(t *testing.T) {
	for _, live := range []bool{true, false} {
		name := map[bool]string{true: "live", false: "idle"}[live]
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newForwardFixture(t, nil)
				r := relayTestServer(t, RelayConfig{})
				_, gate := relayTestConnectGated(t, r, f.b.net)
				via, _ := relayTestConnect(t, r, f.client.net)
				c, err := f.client.net.dialVia(testCtx(t), via, f.b.kp.Public)
				if err != nil {
					t.Fatal(err)
				}
				peer, err := acceptFrom(testCtx(t), f.b.net, f.client.kp.Public)
				if err != nil {
					t.Fatal(err)
				}
				if !live {
					gate.hold()
					time.Sleep(3 * time.Minute)
					synctest.Wait()
					if c.Err() == nil || peer.Err() == nil {
						t.Fatal("a connection carrying nothing outlived a silence of 3 min")
					}
					gate.release()
					return
				}
				st, err := c.OpenStream(testCtx(t))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := st.Write([]byte{1}); err != nil {
					t.Fatal(err)
				}
				answer, err := peer.acceptStream(testCtx(t))
				if err != nil {
					t.Fatal(err)
				}
				ctx, stop := context.WithCancel(t.Context())
				defer stop()
				written := make(chan error, 1)
				go func() {
					chunk := make([]byte, 64)
					for ctx.Err() == nil {
						if _, err := answer.Write(chunk); err != nil {
							written <- err
							return
						}
						time.Sleep(100 * time.Millisecond)
					}
					written <- answer.CloseWrite()
				}()
				got := make(chan int64, 1)
				read := make(chan error, 1)
				go func() {
					n, err := io.Copy(io.Discard, st)
					got <- n
					read <- err
				}()
				time.Sleep(time.Second)
				synctest.Wait()

				gate.hold()
				// A new connection is made and probes the silent one.
				connectForwardTest(t, f.client, f.b)
				time.Sleep(3 * time.Minute)
				synctest.Wait()
				if c.Err() != nil || peer.Err() != nil {
					stop()
					t.Fatalf("a live connection ended for silence: %v, %v", c.Err(), peer.Err())
				}
				if !peer.sess.Overdue() {
					t.Fatal("the silent connection is not set aside for new streams")
				}
				gate.release()
				time.Sleep(5 * time.Second)
				synctest.Wait()
				stop()
				if err := <-written; err != nil {
					t.Fatal(err)
				}
				if err := <-read; err != nil {
					t.Fatalf("stream did not end cleanly: %v", err)
				}
				// About 10 chunks before the silence, as many after.
				if n := <-got; n < 64*20 {
					t.Fatalf("read only %d bytes", n)
				}
				if errors.Is(c.Err(), mux.ErrTimeout) || errors.Is(peer.Err(), mux.ErrTimeout) {
					t.Fatal("a live connection timed out")
				}
			})
		})
	}
}
