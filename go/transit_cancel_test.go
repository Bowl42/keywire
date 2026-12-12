package keywire

import (
	"context"
	"errors"
	"testing"

	"github.com/Bowl42/keywire/go/internal/mux"
)

func TestTransitCancelInnerHandshake(t *testing.T) {
	p := newTransitPair(t, registeredTarget)
	checkMain := p.hold(t)
	carrier := relayConn(p.b, p.route.Last.URL)
	// Acknowledge delivery and consume the first inner IK message, then
	// withhold the reply. Keep the target stream open through cancellation
	// so local cleanup cannot account for either reservation being freed.
	first := make(chan *mux.Stream, 1)
	carrier.registerService(transitDelivery, func(st *mux.Stream) { first <- st })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- p.a.ProbeTransit(ctx, p.key) }()
	var st *mux.Stream
	select {
	case st = <-first:
	case err := <-result:
		t.Fatalf("probe ended before delivery: %v", err)
	case <-testCtx(t).Done():
		t.Fatal("delivery timeout")
	}
	defer st.Reset(CodeCancel)
	if _, err := st.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	msg, err := newFramedStream(st).ReadInto(testCtx(t), nil)
	if err != nil || len(msg) <= headerSize || msg[0] != wireVersion || msg[1] != patternIK {
		t.Fatal("missing inner IK", err)
	}
	p.active(t, 1)
	checkSlot := func(want bool, count int32) {
		t.Helper()
		p.a.mu.Lock()
		path := p.a.paths[p.key]
		busy := path != nil && path.testingRelay
		p.a.mu.Unlock()
		if path == nil || busy != want || p.a.pathDials.Load() != count {
			t.Fatalf("testingRelay=%v pathDials=%d", busy, p.a.pathDials.Load())
		}
	}
	checkSlot(true, 1)
	select {
	case err := <-result:
		t.Fatalf("probe returned before cancellation: %v", err)
	default:
	}
	cancel()
	select {
	case err := <-result:
		if err == nil || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("canceled probe: %v", err)
		}
		t.Logf("inner handshake interrupted: %v", err)
	case <-testCtx(t).Done():
		t.Fatal("probe did not unblock on cancellation")
	}
	checkSlot(false, 0)
	p.active(t, 0)
	checkMain()
	carrier.registerService(transitDelivery, p.b.relayIncoming(carrier, make(chan struct{}, forwardedPerConn), relayTransit))
	p.probe(t)
	checkSlot(false, 0)
	if p.a.primary(p.key) != p.primary {
		t.Fatal("retry displaced the original primary")
	}
}
