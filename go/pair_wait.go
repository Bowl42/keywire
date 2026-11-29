package keywire

import (
	"bytes"
	"context"
	"fmt"
	"time"
)

// While a pairing waits for its answer, the dialer shows it is still there:
// it sends an empty message every third of Limits.PairIdle, and pairDone
// once it has the answer, after which the path carries records. A closed
// path or a silence of PairIdle, as when a phone suspends the page, ends
// the wait. The page's own messages are what count, not the socket being
// open, so that a page that stopped running is noticed too.
var pairDone = []byte{1}

// watchPairing reads the dialer's keepalives until pairDone, which may come
// only once acked is closed, as the ack is sent. It returns an error once
// the path fails, stays silent for idle, carries anything else, or ctx
// ends; then the path is closed.
func watchPairing(ctx context.Context, path msgPath, idle time.Duration, acked <-chan struct{}) error {
	var buf []byte
	for {
		read, cancel := context.WithTimeout(ctx, idle)
		msg, err := path.ReadInto(read, buf)
		cancel()
		switch {
		case err != nil:
			_ = path.Close()
			return fmt.Errorf("%w: pairing dialer gone: %v", errHandshake, err)
		case bytes.Equal(msg, pairDone) && closed(acked):
			return nil
		case len(msg) != 0:
			_ = path.Close()
			return fmt.Errorf("%w: unexpected message while pairing", errHandshake)
		}
		buf = msg
	}
}

// keepPairing sends the dialer's keepalives until the returned stop is
// called, which returns once none is being written.
func keepPairing(ctx context.Context, path msgPath, every time.Duration) (stop func()) {
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(every)
		defer tick.Stop()
		for {
			select {
			case <-quit:
				return
			case <-tick.C:
				if path.Write(ctx, nil) != nil {
					return
				}
			}
		}
	}()
	return func() { close(quit); <-done }
}

func closed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}
