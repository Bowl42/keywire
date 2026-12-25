package keywire

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/openvandra/keywire/go/internal/wspath"
)

// Backoff from a relay at which another process registered this Node.
const (
	replacedBackoff    = 30 * time.Second
	maxReplacedBackoff = 5 * time.Minute
)

func (n *Network) runRelays() {
	r := n.relays
	defer close(r.done)
	defer r.workers.Wait()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		urls := n.relayURLs()
		r.mu.Lock()
		for _, url := range urls {
			if r.entries[url] == nil && len(r.entries) < maxRelayURLs {
				r.entries[url] = &relayEntry{state: RelayState{URL: url}}
			}
		}
		for url, e := range r.entries {
			wanted := slices.Contains(urls, url)
			if e.wanted && !wanted {
				if e.cancel != nil {
					e.cancel()
				}
				if e.conn != nil {
					if e.conn.observer != nil {
						e.conn.terminalObserved("idle")
					}
					_ = e.conn.Close()
				}
			}
			e.wanted = wanted
			if e.conn != nil {
				select {
				case <-e.conn.Done():
					e.state.RTT = e.conn.RTT()
					e.state.Connected = false
					e.state.Since = time.Now()
					err := e.conn.Err()
					e.state.LastError = err.Error()
					e.conn = nil
					if errors.Is(err, wspath.ErrReplaced) {
						e.replaced(url)
					} else {
						e.displaced = false
						if time.Since(e.idle) >= 30*time.Second {
							e.delay = 0
						}
						e.retry(time.Second, time.Minute)
					}
				default:
				}
			}
			if !wanted && e.refs == 0 && e.ready == nil && (e.conn == nil || time.Since(e.idle) >= relayIdle && e.conn.sess.StreamCount() == 0) {
				if e.conn != nil {
					if e.conn.observer != nil {
						e.conn.terminalObserved("idle")
					}
					_ = e.conn.Close()
				}
				delete(r.entries, url)
				continue
			}
			if wanted && e.conn == nil && e.ready == nil && !time.Now().Before(e.next) {
				n.startRelayLocked(e, false)
			}
		}
		r.noteLocked()
		r.mu.Unlock()
		select {
		case <-n.done:
			r.mu.Lock()
			r.closeWatchesLocked()
			for _, e := range r.entries {
				if e.cancel != nil {
					e.cancel()
				}
				if e.conn != nil {
					if e.conn.observer != nil {
						e.conn.terminalObserved("network_closed")
					}
					_ = e.conn.Close()
				}
			}
			r.mu.Unlock()
			return
		case <-ticker.C:
		case <-r.wake:
		}
	}
}

// startRelayLocked starts at most one attempt per URL; r.mu is held.
func (n *Network) startRelayLocked(e *relayEntry, peer bool) {
	r := n.relays
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel, e.ready = cancel, make(chan struct{})
	priority := make(chan struct{})
	e.priority = priority
	if peer {
		close(priority)
		e.priority = nil
	}
	r.workers.Go(func() {
		defer cancel()
		dial := n.dialRelay
		if n.cfg.relayDial != nil {
			dial = n.cfg.relayDial
		}
		var c *Conn
		var err error
		slots := r.dials
		acquired := false
		if !peer {
			select {
			case slots <- struct{}{}:
				acquired = true
			case <-priority:
				peer = true
			case <-ctx.Done():
				err = ctx.Err()
			}
		}
		if peer && err == nil {
			slots = r.peerDials
			select {
			case slots <- struct{}{}:
				acquired = true
			case <-ctx.Done():
				err = ctx.Err()
			}
		}
		if acquired {
			attempt, stop := context.WithTimeout(ctx, n.cfg.Limits.HandshakeTimeout)
			c, err = dial(attempt, e.state.URL)
			stop()
			<-slots
		}
		if err == nil && ctx.Err() != nil {
			_ = c.Close()
			c = nil
			err = ctx.Err()
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		e.cancel = nil
		e.priority = nil
		if err == nil {
			e.conn, e.state.Connected, e.state.LastError = c, true, ""
			e.state.Since = time.Now()
			e.idle = time.Now()
			r.noteLocked()
		} else if !errors.Is(err, context.Canceled) {
			e.state.Connected, e.state.LastError = false, err.Error()
			e.state.Since = time.Now()
			e.retry(time.Second, time.Minute)
		}
		select {
		case <-n.done:
			if c != nil {
				if c.observer != nil {
					c.terminalObserved("network_closed")
				}
				_ = c.Close()
			}
		default:
		}
		close(e.ready)
		e.ready = nil
	})
}

// retry schedules the next attempt after a jittered delay that doubles from
// least up to most.
func (e *relayEntry) retry(least, most time.Duration) {
	e.delay = min(max(least, e.delay*2), most)
	delay := min(most, max(least, time.Duration(float64(e.delay)*(0.8+0.4*rand.Float64()))))
	e.next = time.Now().Add(delay)
}

// replaced backs off from a relay at which another running process with
// this Node's key took over the registration; redialing at once would only
// displace that process in turn.
func (e *relayEntry) replaced(url string) {
	if !e.displaced {
		e.displaced = true
		slog.Warn("another process with this Node's key registered at the relay; backing off", "relay", url)
	}
	e.retry(replacedBackoff, maxReplacedBackoff)
}
