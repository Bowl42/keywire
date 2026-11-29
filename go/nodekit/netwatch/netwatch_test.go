package netwatch

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestWatcherWaitsForTheNetworkToSettle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source := make(chan struct{}, 1)
		var calls atomic.Int32
		w := &Watcher{Changed: func() { calls.Add(1) }, changes: func(context.Context) (<-chan struct{}, error) { return source, nil }}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go w.Run(ctx)
		change := func() { source <- struct{}{}; synctest.Wait() }
		change()
		time.Sleep(DefaultDebounce / 2)
		change()
		time.Sleep(DefaultDebounce - time.Millisecond)
		synctest.Wait()
		if calls.Load() != 0 {
			t.Fatal("called before the network was quiet")
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatalf("calls = %d after the network settled", calls.Load())
		}
		// A burst is waited out for at most five Debounces.
		for range 10 {
			change()
			time.Sleep(DefaultDebounce / 2)
		}
		synctest.Wait()
		if calls.Load() != 2 {
			t.Fatalf("calls = %d through a long burst", calls.Load())
		}
		time.Sleep(DefaultPoll)
		synctest.Wait()
		if calls.Load() < 3 {
			t.Fatal("not called on the poll")
		}
	})
}

func TestWatcherPollsWithoutNotifications(t *testing.T) {
	for name, source := range map[string]func(context.Context) (<-chan struct{}, error){
		"unavailable": func(context.Context) (<-chan struct{}, error) { return nil, ErrUnsupported },
		"stopped": func(context.Context) (<-chan struct{}, error) {
			c := make(chan struct{})
			close(c)
			return c, nil
		},
	} {
		synctest.Test(t, func(t *testing.T) {
			var calls, failures atomic.Int32
			w := &Watcher{Changed: func() { calls.Add(1) }, Failed: func(error) { failures.Add(1) }, changes: source}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			go w.Run(ctx)
			time.Sleep(DefaultFallback)
			synctest.Wait()
			if calls.Load() != 1 || failures.Load() != 1 {
				t.Fatalf("%s: calls %d, failures %d", name, calls.Load(), failures.Load())
			}
		})
	}
}

func TestWatcherRefusesNegativeSettings(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("a negative Debounce was taken")
		}
	}()
	(&Watcher{Debounce: -1}).Run(t.Context())
}
