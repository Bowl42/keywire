package keywire

import (
	"testing"

	"github.com/Bowl42/keywire/go/observe/observetest"
)

func TestTransitLimitLabel(t *testing.T) {
	f := newForwardFixture(t, nil)
	for _, kind := range []relayIncomingKind{relayForwarded, relayTransit} {
		rec := new(observetest.Recorder)
		n := Network{cfg: f.a.net.cfg}
		n.cfg.Observer = rec
		st, err := f.ab.sess.OpenStream(testCtx(t))
		if err != nil {
			t.Fatal(err)
		}
		n.relayIncoming(f.ab, make(chan struct{}), kind)(st)
		events := rec.Events("keywire.limit")
		if len(events) != 1 || events[0].Attrs[0].Key != "limit" || events[0].Attrs[0].Value.AsString() != "forward_conn" {
			t.Errorf("kind %d: %v", kind, events)
		}
	}
}
