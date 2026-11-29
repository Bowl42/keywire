package keywire

import (
	"context"
	"errors"
	"slices"
	"strings"
)

// maxRelayWatches bounds the RelayWatches open on one Network at once.
const maxRelayWatches = 16

// RelayRegistration is one of this device's registrations at its relays
// (Config.Relays), as a RelayWatch reports it: one session, so that a
// registration made again after a drop is another.
type RelayRegistration struct {
	// URL is the relay's, as Config.Relays gave it.
	URL  string
	conn *Conn
}

// RelayWatch follows this device's registrations at its relays.
type RelayWatch struct {
	n       *Network
	changed chan struct{}
}

// WatchRelays starts following this device's registrations at its relays.
// The watch is signalled on Changed after every change that follows; it
// ends, its channel closed, when ctx ends or the Network closes. At most 16
// are open at once on one Network; past that it fails with ErrBusy.
func (n *Network) WatchRelays(ctx context.Context) (*RelayWatch, error) {
	r := n.relays
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, ErrClosed
	}
	if len(r.watches) >= maxRelayWatches {
		return nil, ErrBusy
	}
	w := &RelayWatch{n: n, changed: make(chan struct{}, 1)}
	r.watches[w] = struct{}{}
	context.AfterFunc(ctx, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.endWatchLocked(w)
	})
	return w, nil
}

// Changed is signalled, coalescing, after any change to the registrations;
// read Registrations after it. It is closed when the watch ends.
func (w *RelayWatch) Changed() <-chan struct{} { return w.changed }

// Registrations returns the registrations up now, in the order of
// Config.Relays' URLs sorted. Read after a signal on Changed, it holds that
// change or a later one: none falls between.
func (w *RelayWatch) Registrations() []RelayRegistration {
	r := w.n.relays
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.regs)
}

// endWatchLocked closes w if it is still open; r.mu is held.
func (r *relayClient) endWatchLocked(w *RelayWatch) {
	if _, ok := r.watches[w]; ok {
		delete(r.watches, w)
		close(w.changed)
	}
}

// noteLocked recomputes the registrations and signals every watch if they
// changed; r.mu is held.
func (r *relayClient) noteLocked() {
	var regs []RelayRegistration
	for url, e := range r.entries {
		if e.wanted && e.conn != nil {
			select {
			case <-e.conn.Done():
				continue
			default:
			}
			regs = append(regs, RelayRegistration{URL: url, conn: e.conn})
		}
	}
	slices.SortFunc(regs, func(a, b RelayRegistration) int { return strings.Compare(a.URL, b.URL) })
	if slices.Equal(regs, r.regs) {
		return
	}
	r.regs = regs
	for w := range r.watches {
		select {
		case w.changed <- struct{}{}:
		default:
		}
	}
}

// closeWatchesLocked ends every watch as the Network closes; r.mu is held.
func (r *relayClient) closeWatchesLocked() {
	r.closed = true
	r.regs = nil
	for w := range r.watches {
		r.endWatchLocked(w)
	}
}

// errNotRelayService refuses a service a Node does not open to a relay.
var errNotRelayService = errors.New("keywire: not a service a Node opens to a relay")

// OpenRelayService opens service on the relay session reg, for services a
// Node opens to a relay (today DiscoveryService alone); any other is an
// error. A registration no longer up fails with ErrClosed.
func (n *Network) OpenRelayService(ctx context.Context, reg RelayRegistration, service byte) (*Stream, error) {
	if !slices.Contains(relayServices, service) {
		return nil, errNotRelayService
	}
	r := n.relays
	r.mu.Lock()
	current := reg.conn != nil && slices.Contains(r.regs, reg)
	r.mu.Unlock()
	if !current {
		return nil, ErrClosed
	}
	st, err := reg.conn.openServiceStream(ctx, service)
	if err != nil {
		return nil, err
	}
	return reg.conn.stream(st), nil
}
