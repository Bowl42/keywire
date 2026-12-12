package keywire

import (
	"testing"
	"time"
)

// The peer opens an application stream as soon as the handshake ends. The
// dialer takes it and reads its route while the dial is still returning.
func TestRelayDialRouteAtFirstStream(t *testing.T) {
	_, f, via, _ := relayFixture(t, RelayConfig{})
	const origin = "ws://relay.example/"
	via.via = origin
	ctx := testCtx(t)
	// Hold the dialing goroutine after the read loop starts, long enough for
	// the first stream to arrive and be read. A sleep adds no ordering, so
	// the race detector sees exactly what an unlucky schedule would.
	hold := func(c *Conn) {
		if c.dialer && c.peer.Key == f.b.kp.Public {
			time.Sleep(300 * time.Millisecond)
		}
	}
	connStarted.Store(&hold)
	t.Cleanup(func() { connStarted.Store(nil) })
	opened := make(chan error, 1)
	go func() {
		peer, err := acceptFrom(ctx, f.b.net, f.client.kp.Public)
		if err == nil {
			var st *Stream
			if st, err = peer.OpenStream(ctx); err == nil {
				_, err = st.Write([]byte{1})
			}
		}
		opened <- err
	}()
	dialed := make(chan error, 1)
	go func() {
		_, err := f.client.net.dialVia(ctx, via, f.b.kp.Public)
		dialed <- err
	}()
	st, err := f.client.net.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r := st.Route()
	if err := <-opened; err != nil {
		t.Fatal(err)
	}
	if err := <-dialed; err != nil {
		t.Fatal(err)
	}
	if r.Kind != "relayed" || r.Via != origin || r.Second != "" || r.ConnID == 0 {
		t.Fatal("wrong route of the first stream", r)
	}
}
