package keywire

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

// A fresh attempt blocks in registration until canceled. A rejected one
// returns before cancellation, even if another registration is pending.
func checkProbeAttempt(t *testing.T, n *Network, key Key, site string, want error) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() { result <- n.ProbeRelay(ctx, key, site) }()
	synctest.Wait()
	cancel()
	if err := <-result; !errors.Is(err, want) {
		t.Errorf("probe %s: got %v, want %v", site, err, want)
	}
}

func TestManagedProbeAcrossIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, key := probeTarget(t)
		a := probePath(t, n, key, probeA, 1, true, true)
		path := func() *pathPeer {
			n.mu.Lock()
			defer n.mu.Unlock()
			return n.paths[key]
		}
		initial := path()
		time.Sleep(299 * time.Second)
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		result := make(chan error, 1)
		go func() { result <- n.ProbeRelay(ctx, key, probeB) }()
		synctest.Wait()
		if n.pathDials.Load() != 1 {
			t.Fatal("registration not pending")
		}
		a.sess.Close()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		n.measurePathsOnce(time.Now())
		if path() != initial {
			t.Error("idle sweep lost pending registration")
		}
		checkProbeAttempt(t, n, key, probeC, ErrBusy)
		reconnected := probePath(t, n, key, probeA, 2, true, true)
		n.pathUsed(key)
		checkProbeAttempt(t, n, key, probeC, ErrBusy)
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) || n.pathDials.Load() != 0 {
			t.Fatalf("cancel: %v, pending %d", err, n.pathDials.Load())
		}
		checkProbeAttempt(t, n, key, probeC, context.Canceled)
		reconnected.sess.Close()
		synctest.Wait()
		n.measurePathsOnce(time.Now().Add(inUseFor))
		if path() != nil || n.pathDials.Load() != 0 {
			t.Fatal("idle peer or dial slot retained after cancellation")
		}
	})
}

func TestManagedProbeSilentAlternate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, key := probeTarget(t)
		a := probePath(t, n, key, probeA, 2, false, true)
		b, remote := latencyConn(t, n, a.peer, time.Millisecond, probeB)
		b.id, b.hash, b.features = 1, []byte{1}, featureAlternates|featureManaged
		n.track(b, false)
		stream, err := b.sess.OpenStream(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = stream.Close() }()
		settleLatency(time.Millisecond)
		remote.drop.Store(true)
		time.Sleep(suspectAfter + nodeKeepAlive)
		synctest.Wait()
		n.measurePathsOnce(time.Now())
		if n.primary(key) != a || !silent(b) || b.Err() != nil || b.sess.GoingAway() || b.sess.StreamCount() == 0 {
			t.Fatal("expected inbound anchor and silent live outbound with a stream")
		}
		checkProbeAttempt(t, n, key, probeB, ErrBusy)
		checkProbeAttempt(t, n, key, probeC, ErrBusy)
		b.sess.GoAway()
		checkProbeAttempt(t, n, key, probeC, context.Canceled)
		if n.pathDials.Load() != 0 {
			t.Fatal("dial slot leaked")
		}
	})
}
