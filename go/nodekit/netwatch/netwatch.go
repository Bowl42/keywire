// Package netwatch tells when this device's network changes: an interface,
// address or route comes or goes. A device passes it on to its
// keywire.Network's NetworkChanged, which tries its paths again.
package netwatch

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ErrUnsupported is Changes' error where the operating system's
// notifications are not used: other than Linux, macOS, the BSDs and
// Windows.
var ErrUnsupported = errors.New("netwatch: network notifications are not supported here")

// Changes notifies of changes to the network, coalesced in a channel of
// one, until ctx ends; it then closes the channel. It closes it early,
// too, if the notifications fail.
func Changes(ctx context.Context) (<-chan struct{}, error) { return changes(ctx) }

// Watcher's defaults.
const (
	DefaultDebounce = time.Second
	DefaultPoll     = 5 * time.Minute
	DefaultFallback = 30 * time.Second
)

// Watcher calls Changed once the network settles after it changes, and
// every Poll besides, for what notifications miss. Without notifications
// it calls Changed every Fallback instead.
type Watcher struct {
	// Changed is typically a keywire.Network's NetworkChanged. Required.
	Changed func()
	// Debounce is how long the network must be quiet after a change; a
	// burst of changes is waited out for at most five times as long.
	// DefaultDebounce if zero.
	Debounce time.Duration
	// Poll and Fallback are DefaultPoll and DefaultFallback if zero.
	Poll     time.Duration
	Fallback time.Duration
	// Failed, if set, is told when notifications are unavailable or stop,
	// and polling at Fallback takes over.
	Failed func(error)

	// changes is Changes, or a test's.
	changes func(context.Context) (<-chan struct{}, error)
}

// Run watches until ctx ends.
func (w *Watcher) Run(ctx context.Context) {
	debounce := orDefault(w.Debounce, DefaultDebounce, "Debounce")
	poll := orDefault(w.Poll, DefaultPoll, "Poll")
	fallback := orDefault(w.Fallback, DefaultFallback, "Fallback")
	source := w.changes
	if source == nil {
		source = Changes
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	changes, err := source(ctx)
	if err != nil {
		w.failed(err)
		changes, poll = nil, fallback
	}
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	timer := time.NewTimer(debounce)
	timer.Stop()
	defer timer.Stop()
	var pending <-chan time.Time
	var deadline time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-changes:
			if !ok {
				if ctx.Err() != nil {
					return
				}
				w.failed(errors.New("netwatch: network notifications stopped"))
				changes = nil
				ticker.Reset(fallback)
				continue
			}
			if pending == nil {
				deadline = time.Now().Add(5 * debounce)
			}
			timer.Reset(min(debounce, time.Until(deadline)))
			pending = timer.C
		case <-pending:
			pending = nil
			w.Changed()
		case <-ticker.C:
			w.Changed()
		}
	}
}

func (w *Watcher) failed(err error) {
	if w.Failed != nil {
		w.Failed(err)
	}
}

func orDefault(v, d time.Duration, name string) time.Duration {
	if v < 0 {
		panic(fmt.Sprintf("netwatch: Watcher.%s must not be negative", name))
	}
	if v == 0 {
		return d
	}
	return v
}
