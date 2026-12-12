package keywire

import (
	"errors"
	"testing"
)

func TestTransitRetiringProbeQuota(t *testing.T) {
	p := newTransitPair(t, registeredTarget)
	c := p.probe(t)
	resume := pauseIdleRelease(t, p.a, c)
	if err := p.a.ProbeTransit(testCtx(t), p.key); !errors.Is(err, ErrBusy) {
		t.Fatalf("retiring alternate before GOAWAY: got %v, want busy", err)
	}
	resume()
	p.active(t, 0)
	p.probe(t)
}
