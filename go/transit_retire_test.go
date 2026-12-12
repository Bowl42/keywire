package keywire

import (
	"io"
	"sync"
	"testing"
	"time"
)

func TestTransitLeaseDuringIdleRelease(t *testing.T) {
	for _, tc := range []string{"with-primary", "without-primary"} {
		t.Run(tc, func(t *testing.T) {
			p := newTransitPair(t, registeredTarget)
			c := p.probe(t)
			a := p.a
			if tc == "without-primary" {
				_ = p.primary.Close()
			}
			resume := pauseIdleRelease(t, a, c)
			if c.sess.GoingAway() || c.Err() != nil {
				t.Fatal("barrier missed live circuit")
			}
			_ = p.primary.Close()
			fresh, err := a.dialRelayed(testCtx(t), p.route.First.URL, p.node)
			if err != nil || a.primary(p.key) != fresh {
				t.Fatal("single-site restoration failed", err)
			}
			a.pathUsed(p.key)
			visible := false
			for _, candidate := range a.RelayCandidates(p.key) {
				if candidate.ID == c.id {
					visible = true
				}
			}
			leased := a.PreferRelay(p.key, fresh.id, c.id, time.Now().Add(time.Minute))
			resume()
			t.Logf("queued circuit visible=%v lease=%v", visible, leased)
			if leased {
				st, err := c.OpenStream(testCtx(t))
				if err != nil {
					t.Fatalf("leased circuit rejected a new stream after sweep: %v", err)
				}
				_ = st.Close()
			} else {
				if visible || a.primary(p.key) != fresh {
					t.Fatal("retiring circuit remained eligible")
				}
				p.active(t, 0)
			}
		})
	}
}

func pauseIdleRelease(t *testing.T, a *Network, c *Conn) func() {
	t.Helper()
	queued, resume := make(chan struct{}, 1), make(chan struct{})
	a.mu.Lock()
	a.idleReleaseGate = func(candidate *Conn) {
		if candidate == c {
			queued <- struct{}{}
			<-resume
		}
	}
	a.mu.Unlock()
	// The roster exchange may still be finishing. Repeat the same
	// sweep until it actually queues this circuit, never guessing
	// the time between selection and GOAWAY.
	now := time.Now().Add(a.cfg.PathRTT.Window + alternateIdle + time.Second)
	var done chan struct{}
	waitFor(t, "idle release barrier", func() bool {
		done = make(chan struct{})
		go func() { a.measurePathsOnce(now); close(done) }()
		select {
		case <-queued:
			return true
		case <-done:
			return false
		}
	})
	finish := sync.OnceFunc(func() {
		a.mu.Lock()
		a.idleReleaseGate = nil
		a.mu.Unlock()
		close(resume)
		<-done
	})
	t.Cleanup(finish)
	return finish
}

func TestTransitRetiringClose(t *testing.T) {
	for _, tc := range []string{"shutdown", "disconnect", "peer-stream"} {
		t.Run(tc, func(t *testing.T) {
			p := newTransitPair(t, registeredTarget)
			c := p.probe(t)
			resume := pauseIdleRelease(t, p.a, c)
			p.last.mu.Lock()
			target := p.last.nodes[relayNode{testNetwork, p.node}]
			p.last.mu.Unlock()
			check := func(want int) {
				t.Helper()
				p.active(t, want)
				p.last.mu.Lock()
				incoming := target.incoming
				p.last.mu.Unlock()
				if incoming != want {
					t.Fatalf("terminal incoming=%d, want %d", incoming, want)
				}
			}
			check(1)
			p.b.mu.Lock()
			var peer *Conn
			for other := range p.b.conns {
				if other.second == p.route.Last.URL {
					peer = other
					break
				}
			}
			p.b.mu.Unlock()
			if peer == nil || c.sess.GoingAway() {
				t.Fatal("missing live peer before GOAWAY")
			}
			switch tc {
			case "shutdown":
				_ = p.a.Close()
			case "disconnect":
				_ = peer.Close()
			case "peer-stream":
				ctx := testCtx(t)
				out, err := peer.OpenStream(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = out.Write([]byte("a")); err != nil {
					t.Fatal(err)
				}
				in, err := p.a.AcceptStream(ctx)
				if err != nil || in.ConnID() != c.id {
					t.Fatal("accept on retiring path", err)
				}
				resume()
				check(1)
				if !c.sess.GoingAway() {
					t.Fatal("late stream prevented GOAWAY")
				}
				if _, err = out.Write([]byte("b")); err != nil {
					t.Fatal(err)
				}
				var data [2]byte
				if _, err = io.ReadFull(in, data[:]); err != nil || string(data[:]) != "ab" {
					t.Fatal("draining stream", err)
				}
				_ = out.Close()
				_ = in.Close()
			}
			waitFor(t, "circuit close", func() bool { return c.Err() != nil })
			check(0)
			resume()
			check(0)
			p.a.mu.Lock()
			marked := c.retiring
			p.a.mu.Unlock()
			if !marked {
				t.Fatal("retiring mark cleared")
			}
			if tc != "shutdown" {
				replacement := p.probe(t)
				check(1)
				_ = replacement.Close()
				check(0)
			}
		})
	}
}
