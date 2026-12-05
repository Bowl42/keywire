package keywire

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestRelayClientSettingsCacheAndIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newForwardFixture(t, nil)
		r := relayTestServer(t, RelayConfig{})
		var mu sync.Mutex
		urls := []string{"ws://first.example/"}
		ready := make(chan struct{})
		var n *Network
		var calls atomic.Int32
		cfg := Config{App: testApp, Network: testNetwork, Keypair: f.b.kp, Roster: f.b.net.cfg.Roster, Limits: DefaultLimits(), Relays: func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(urls) }}
		cfg.relayDial = func(context.Context, string) (*Conn, error) {
			<-ready
			calls.Add(1)
			c, _ := relayTestConnect(t, r, n)
			return c, nil
		}
		var err error
		n, err = New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = n.Close() }()
		close(ready)
		synctest.Wait()
		states := n.RelayStatus()
		if len(states) != 1 || !states[0].Connected || states[0].Since.IsZero() {
			t.Fatalf("registration status: %+v", states)
		}
		first, release, err := n.acquireRelay(testCtx(t), urls[0])
		if err != nil {
			t.Fatal(err)
		}
		release()
		again, release, err := n.acquireRelay(testCtx(t), urls[0])
		if err != nil {
			t.Fatal(err)
		}
		release()
		if first != again || calls.Load() != 1 {
			t.Fatal("session cache missed")
		}
		mu.Lock()
		urls = []string{"ws://second.example/"}
		mu.Unlock()
		n.NetworkChanged()
		synctest.Wait()
		select {
		case <-first.Done():
		default:
			t.Fatal("removed registration stayed connected")
		}
		if states := n.RelayStatus(); len(states) != 1 || states[0].URL != "ws://second.example/" || !states[0].Connected {
			t.Fatal(states)
		}
		cached, release, err := n.acquireRelay(testCtx(t), "ws://dial.example/")
		if err != nil {
			t.Fatal(err)
		}
		release()
		time.Sleep(relayIdle + time.Second)
		synctest.Wait()
		select {
		case <-cached.Done():
		default:
			t.Fatal("idle dialing session stayed open")
		}
	})
}

func TestRelayClientBackoffAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		f := newForwardDevice(t)
		n, err := New(Config{App: testApp, Network: testNetwork, Keypair: f.kp, Roster: f.net.cfg.Roster, Limits: DefaultLimits(), Relays: func() []string { return []string{"ws://relay.example/"} }, relayDial: func(ctx context.Context, _ string) (*Conn, error) {
			count := calls.Add(1)
			if count > 2 {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return nil, errors.New("synthetic connection refused")
		}})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = n.Close() }()
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatal("missing initial attempt")
		}
		states := n.RelayStatus()
		if len(states) != 1 || states[0].Connected || states[0].LastError == "" {
			t.Fatal("missing failure status")
		}
		// Bursts of notifications must not collapse failure backoff into a busy loop.
		for range 10 {
			n.NetworkChanged()
			synctest.Wait()
		}
		if calls.Load() != 1 {
			t.Fatal("backoff bypassed")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if calls.Load() != 2 {
			t.Fatal("missing retry after network change")
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if calls.Load() != 3 {
			t.Fatal("missing next attempt")
		}
		if err := n.Close(); err != nil {
			t.Fatal(err)
		}
		if calls.Load() != 3 {
			t.Fatal("dialed after close")
		}
	})
}

func TestRelayClientCancelsUnsharedAttempt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newForwardDevice(t)
		started, canceled := make(chan struct{}), make(chan struct{})
		n, err := New(Config{App: testApp, Network: testNetwork, Keypair: f.kp, Roster: f.net.cfg.Roster, Limits: DefaultLimits(), relayDial: func(ctx context.Context, _ string) (*Conn, error) {
			close(started)
			<-ctx.Done()
			close(canceled)
			return nil, ctx.Err()
		}})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = n.Close() }()
		ctx, cancel := context.WithCancel(testCtx(t))
		result := make(chan error, 1)
		go func() { _, _, err := n.acquireRelay(ctx, "ws://relay.example/"); result <- err }()
		<-started
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatal("canceled caller succeeded", err)
		}
		synctest.Wait()
		select {
		case <-canceled:
		default:
			t.Fatal("unshared relay attempt survived cancellation")
		}
	})
}

func TestRelayRegistrationsBoundHandshakesAndReachEveryURL(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newForwardDevice(t)
		urls := make([]string, 12)
		for i := range urls {
			urls[i] = fmt.Sprintf("wss://relay-%d.example/", i)
		}
		release := make(chan struct{})
		var active, peak, calls atomic.Int32
		n, err := New(Config{App: testApp, Network: testNetwork, Keypair: f.kp, Roster: f.net.cfg.Roster, Relays: func() []string { return urls }, relayDial: func(ctx context.Context, _ string) (*Conn, error) {
			calls.Add(1)
			count := active.Add(1)
			for old := peak.Load(); count > old && !peak.CompareAndSwap(old, count); old = peak.Load() {
			}
			defer active.Add(-1)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-release:
				return nil, errors.New("synthetic offline relay")
			}
		}})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = n.Close() }()
		synctest.Wait()
		if calls.Load() != 4 {
			t.Fatalf("initial handshakes: %d", calls.Load())
		}
		close(release)
		synctest.Wait()
		if calls.Load() != int32(len(urls)) || peak.Load() > 4 {
			t.Fatalf("calls=%d, peak=%d", calls.Load(), peak.Load())
		}
	})
}
