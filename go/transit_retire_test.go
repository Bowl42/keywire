package keywire

import (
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
			queued, resume := make(chan struct{}, 1), make(chan struct{})
			a.mu.Lock()
			a.idleReleaseGate = func(candidate *Conn) {
				if candidate == c {
					queued <- struct{}{}
					<-resume
				}
			}
			a.mu.Unlock()
			defer func() {
				a.mu.Lock()
				a.idleReleaseGate = nil
				a.mu.Unlock()
				if resume != nil {
					close(resume)
				}
			}()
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
			close(resume)
			<-done
			resume = nil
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
