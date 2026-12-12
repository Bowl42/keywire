package keywire

import (
	"errors"
	"testing"
)

func TestTransitRetiringProbeQuota(t *testing.T) {
	for _, tc := range []string{"release", "close-first"} {
		t.Run(tc, func(t *testing.T) {
			p := newTransitPair(t, registeredTarget)
			if p.a.cfg.PathRTT.Alternates != 1 {
				t.Fatal("expected one alternate slot")
			}
			c := p.probe(t)
			resume := pauseIdleRelease(t, p.a, c)
			_ = p.primary.Close()
			fresh, err := p.a.dialRelayed(testCtx(t), p.route.First.URL, p.node)
			if err != nil || p.a.primary(p.key) != fresh {
				t.Fatal("single-site restoration failed", err)
			}
			p.a.pathUsed(p.key)
			if c.sess.GoingAway() || c.Err() != nil || p.a.pathDials.Load() != 0 {
				t.Fatal("expected live queued circuit and no probe in flight")
			}
			p.active(t, 1)
			if err := p.a.ProbeTransit(testCtx(t), p.key); !errors.Is(err, ErrBusy) {
				t.Fatalf("retiring alternate before GOAWAY: got %v, want busy", err)
			}
			if tc == "close-first" {
				_ = c.Close()
				p.active(t, 0)
			}
			resume()
			p.active(t, 0)
			replacement := p.probe(t)
			if replacement == c || p.a.primary(p.key) != fresh {
				t.Fatal("expected a new alternate and the restored primary")
			}
			_ = replacement.Close()
			p.active(t, 0)
		})
	}
}
