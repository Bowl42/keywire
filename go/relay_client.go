package keywire

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/openvandra/keywire/go/dialpolicy"
	"github.com/openvandra/keywire/go/internal/mux"
	"github.com/openvandra/keywire/go/internal/wspath"
	"github.com/openvandra/keywire/go/observe"
)

// maxRelayURLs bounds the relays held: this Node's registrations, and the
// relays of each of 32 owners, each at most MaxRelays.
const maxRelayURLs = MaxRelays + 32*MaxRelays
const relayIdle = 30 * time.Second

// RelayState describes this Node's registration at one of Config.Relays.
type RelayState struct {
	// URL is the relay's, as Config.Relays gave it.
	URL string
	// Connected says the registration is up now.
	Connected bool
	// Since is when it last went up or down; zero before the first try.
	Since time.Time
	// LastError is why it went down or failed last, empty while up.
	LastError string
	// RTT is the registration's smoothed round trip, zero until measured.
	RTT time.Duration
}

type relayClient struct {
	mu        sync.Mutex
	entries   map[string]*relayEntry
	wake      chan struct{}
	done      chan struct{}
	workers   sync.WaitGroup
	dials     chan struct{}
	peerDials chan struct{}
	// regs are the registrations up, as RelayWatch reports them; watches
	// are the watches open, and closed is set as the Network closes.
	regs    []RelayRegistration
	watches map[*RelayWatch]struct{}
	closed  bool
}
type relayEntry struct {
	state    RelayState
	conn     *Conn
	wanted   bool
	refs     int
	idle     time.Time
	ready    chan struct{}
	priority chan struct{}
	cancel   context.CancelFunc
	next     time.Time
	delay    time.Duration
	// displaced is set while another process holds this Node's registration.
	displaced bool
}

func (n *Network) initRelays() {
	n.relays = &relayClient{entries: make(map[string]*relayEntry), wake: make(chan struct{}, 1), done: make(chan struct{}), dials: make(chan struct{}, 4), peerDials: make(chan struct{}, 4), watches: make(map[*RelayWatch]struct{})}
	go n.runRelays()
}

// RelayStatus returns the state of each of Config.Relays, in its order.
func (n *Network) RelayStatus() []RelayState {
	urls := n.relayURLs()
	n.relays.mu.Lock()
	defer n.relays.mu.Unlock()
	out := make([]RelayState, 0, len(urls))
	for _, url := range urls {
		if e := n.relays.entries[url]; e != nil {
			state := e.state
			if e.conn != nil {
				state.RTT = e.conn.RTT()
			}
			out = append(out, state)
		} else {
			out = append(out, RelayState{URL: url})
		}
	}
	return out
}

func (n *Network) relayURLs() []string {
	if n.cfg.Relays == nil {
		return nil
	}
	list := n.cfg.Relays()
	// A list keywire cannot take is not cut to fit: no relay is used.
	if !validRelayList(list) {
		slog.Warn("keywire: Config.Relays must give at most 256 distinct ws or wss URLs; using none", "count", len(list))
		return nil
	}
	return slices.Clone(list)
}

// NetworkChanged probes existing paths while retrying direct paths and relay settings.
func (n *Network) NetworkChanged() {
	n.mu.Lock()
	var conns []*Conn
	for c := range n.conns {
		conns = append(conns, c)
	}
	n.mu.Unlock()
	n.relays.mu.Lock()
	retryAt := time.Now().Add(time.Second)
	for _, e := range n.relays.entries {
		if !e.displaced && e.next.After(retryAt) {
			e.next = retryAt
		}
		if e.conn != nil {
			conns = append(conns, e.conn)
		}
	}
	n.relays.mu.Unlock()
	n.probeConns(conns)
	n.portmap.reset()
	n.peersChanged(Key{}, true)
	select {
	case n.relays.wake <- struct{}{}:
	default:
	}
}

func (n *Network) dialRelay(ctx context.Context, url string) (result *Conn, resultErr error) {
	if n.cfg.Observer != nil {
		var end observe.EndFunc
		ctx, end = n.startObserved(ctx, observe.Op{Name: "keywire.relay.register", Attrs: []observe.Attr{observe.S("endpoint", observedEndpoint(url))}})
		defer func() { end(n.endObserved(ctx, resultErr)) }()
	}

	at, err := relayNetworkURL(url, n.cfg.Network)
	if err != nil {
		return nil, err
	}
	ws, err := wspath.Dial(dialpolicy.WithPolicy(ctx, n.cfg.DialPolicy), at, maxRelayMessage)
	if err != nil {
		return nil, err
	}
	hs, err := dialRelayHandshake(ctx, ws, n.cfg)
	if err != nil {
		_ = ws.Close()
		return nil, err
	}
	c := newConn(ws, hs, Peer{Key: Key(hs.RemoteStatic())}, true, n.cfg.Limits, nil, func(c *Conn, cfg *mux.Config) { n.observeConn(c, cfg) })
	c.relay = true
	c.via = url
	if c.observer != nil {
		c.since = time.Now()
		c.upObserved()
		c.sess.AfterClose(c.downObserved)
	}
	n.registerRelayIncoming(c)
	return c, nil
}

func (n *Network) acquireRelay(ctx context.Context, url string) (*Conn, func(), error) {
	r := n.relays
	r.mu.Lock()
	select {
	case <-n.done:
		r.mu.Unlock()
		return nil, nil, ErrClosed
	default:
	}
	e := r.entries[url]
	if e == nil {
		if len(r.entries) == maxRelayURLs {
			r.mu.Unlock()
			return nil, nil, errors.New("keywire: relay URL limit")
		}
		e = &relayEntry{state: RelayState{URL: url}}
		r.entries[url] = e
	}
	e.refs++
	if e.priority != nil {
		close(e.priority)
		e.priority = nil
	}
	release := func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		e.refs--
		e.idle = time.Now()
		if e.refs == 0 && !e.wanted && e.cancel != nil {
			e.cancel()
		}
	}
	if e.conn != nil {
		select {
		case <-e.conn.Done():
			e.conn = nil
		default:
		}
	}
	if e.conn == nil && e.ready == nil && e.displaced && time.Now().Before(e.next) {
		r.mu.Unlock()
		release()
		return nil, nil, wspath.ErrReplaced
	}
	if e.conn == nil {
		if e.ready == nil {
			n.startRelayLocked(e, true)
		}
		ready := e.ready
		r.mu.Unlock()
		select {
		case <-ready:
		case <-ctx.Done():
			release()
			return nil, nil, ctx.Err()
		case <-n.done:
			release()
			return nil, nil, ErrClosed
		}
		r.mu.Lock()
	}
	c := e.conn
	last := e.state.LastError
	r.mu.Unlock()
	if c == nil {
		release()
		return nil, nil, errors.New(last)
	}
	return c, release, nil
}

// dialRelayed connects to the owner Node node through the relay at url.
func (n *Network) dialRelayed(ctx context.Context, url string, node NodeID) (result *Conn, resultErr error) {
	target, ok := n.cfg.Roster.dialed(func(_ Key, id NodeID) bool { return id == node })
	if !ok || target.conflict {
		return nil, fmt.Errorf("%w: Node %s", ErrNotAdmitted, node)
	}
	var observation *dialObservation
	if n.cfg.Observer != nil {
		var end observe.EndFunc
		ctx, end = n.startObserved(ctx, observe.Op{Name: "keywire.dial", Attrs: []observe.Attr{observe.S("peer", target.key.String()), observe.MS("route", "relayed"), observe.MS("transport", "stream"), observe.S("via", observedEndpoint(url))}})
		observation = &dialObservation{stage: "transport"}
		defer func() { end(n.finishDialObserved(ctx, resultErr, observation)) }()
	}
	via, release, err := n.acquireRelay(ctx, url)
	if err != nil {
		return nil, err
	}
	c, err := n.dialViaPath(ctx, via, target.key, observation)
	if err != nil {
		release()
		return nil, err
	}
	go func() { <-c.Done(); release() }()
	return c, nil
}
