package keywire

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/Bowl42/keywire/go/internal/compress"
	"github.com/Bowl42/keywire/go/internal/mux"
	"github.com/Bowl42/keywire/go/observe"
)

// Stream is a reliable, ordered, flow-controlled byte stream to one peer.
// Read and Write may run concurrently; concurrent Writes are serialized.
// Write returns once the data is buffered within the flow-control windows,
// like a socket's.
type Stream struct {
	st   *mux.Stream
	peer Peer
	// conn is the connection the stream runs on.
	conn *Conn
	// rd and wr decode and encode a compressed stream; nil on any other.
	rd *compress.Reader
	wr *compress.Queue
	// rmu serializes reads of a compressed stream.
	rmu sync.Mutex
	// plainOnly is set on a compressed stream whose writes this side's
	// Config.Compression has go plain.
	plainOnly bool
}

// Peer is the device at the other end.
func (s *Stream) Peer() Peer { return s.peer }

// Read reads data from the peer. It returns io.EOF once the peer has
// closed its side, a *ResetError once either side reset the stream,
// ErrStreamClosed after Close, and os.ErrDeadlineExceeded past the read
// deadline.
func (s *Stream) Read(p []byte) (int, error) {
	if s.rd == nil {
		return s.st.Read(p)
	}
	return s.readCompressed(p)
}

// Write writes data to the peer, waiting for flow-control credit as
// needed; on a compressed stream it returns once the data is queued for
// the encoder, which holds at most 64 KiB. Past the write deadline it
// returns os.ErrDeadlineExceeded, having written what it could.
func (s *Stream) Write(p []byte) (int, error) {
	if s.wr == nil {
		return s.st.Write(p)
	}
	return s.writeCompressed(p)
}

// Drain waits until everything written is handed to the connection, at
// most until the write deadline, past which it returns
// os.ErrDeadlineExceeded. On a compressed stream, a Write may return with
// its data still queued for the encoder, which sends it whatever the
// deadline; a writer that must have its data gone by the deadline calls
// Drain after its writes, and resets the stream if it fails. On any other
// stream a Write returns once its data is handed over, and Drain returns
// at once.
func (s *Stream) Drain() error {
	if s.wr == nil {
		return nil
	}
	return s.wr.Drain()
}

// CloseWrite tells the peer no more data follows, after what was written;
// reading carries on.
func (s *Stream) CloseWrite() error {
	if s.wr != nil {
		// The end follows what is still queued for the encoder.
		return s.wr.CloseWrite()
	}
	return s.st.CloseWrite()
}

// Close ends the stream gracefully: what was written still reaches the
// peer, followed by the end of the stream, while data from the peer is
// dropped until it closes too. It does not wait.
func (s *Stream) Close() error {
	if s.wr != nil {
		// The end follows what is still queued for the encoder.
		s.st.CloseRead()
		err := s.wr.CloseWrite()
		s.endRead()
		return err
	}
	return s.st.Close()
}

// Reset aborts both directions at once, discarding what was not yet sent
// or read; the peer's reads and writes fail with a *ResetError carrying
// code, which is at most 2^53-1.
func (s *Stream) Reset(code uint64) {
	s.st.Reset(code)
	s.endWrite()
	s.endRead()
}

// SetDeadline sets the read and write deadlines, as net.Conn's.
func (s *Stream) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)
	return s.SetWriteDeadline(t)
}

// SetReadDeadline sets the read deadline; zero means none.
func (s *Stream) SetReadDeadline(t time.Time) error { return s.st.SetReadDeadline(t) }

// SetWriteDeadline sets the write deadline; zero means none.
func (s *Stream) SetWriteDeadline(t time.Time) error {
	if s.wr != nil {
		s.wr.SetDeadline(t)
	}
	return s.st.SetWriteDeadline(t)
}

// inbox holds the streams peers opened until AcceptStream takes them: a
// bounded queue for each peer, served in turn so that no peer starves the
// others, within a bound for all of them.
type inbox struct {
	mu      sync.Mutex
	queues  map[Key][]*Stream
	turns   []Key // peers with streams queued, in the order they are served
	total   int
	perPeer int
	max     int
	ready   chan struct{}
	closed  bool
}

func newInbox(perPeer, max int) *inbox {
	return &inbox{queues: map[Key][]*Stream{}, perPeer: perPeer, max: max, ready: make(chan struct{}, 1)}
}

// push queues st, or reports false if its peer's queue or the inbox is
// full, the inbox closed, or st's connection revoked: revoke drops what
// that queued under the same lock, after setting revoking.
func (b *inbox) push(st *Stream) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	key := st.peer.Key
	q := b.queues[key]
	if b.closed || st.conn != nil && st.conn.revoking.Load() {
		return false
	}
	if len(q) >= b.perPeer || b.total >= b.max {
		if st.conn != nil && st.conn.observer != nil {
			st.conn.observer.Event(context.Background(), observe.Event{Name: "keywire.limit", Attrs: []observe.Attr{observe.MS("limit", "inbox"), observe.S("peer", key.String())}})
		}
		return false
	}
	if len(q) == 0 {
		b.turns = append(b.turns, key)
	}
	b.queues[key] = append(q, st)
	b.total++
	select {
	case b.ready <- struct{}{}:
	default:
	}
	return true
}

// pop takes the next peer's oldest stream, if any.
func (b *inbox) pop() (*Stream, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, false, ErrClosed
	}
	if len(b.turns) == 0 {
		return nil, false, nil
	}
	key := b.turns[0]
	b.turns = b.turns[1:]
	q := b.queues[key]
	st := q[0]
	q[0] = nil
	if q = q[1:]; len(q) == 0 {
		delete(b.queues, key)
	} else {
		b.queues[key] = q
		b.turns = append(b.turns, key)
	}
	b.total--
	if len(b.turns) == 0 {
		b.turns = nil
	} else {
		// Another waiter may take the rest.
		select {
		case b.ready <- struct{}{}:
		default:
		}
	}
	return st, true, nil
}

// drop removes the streams queued from c, which has closed.
func (b *inbox) drop(c *Conn) {
	b.mu.Lock()
	defer b.mu.Unlock()
	key := c.peer.Key
	q := b.queues[key]
	kept := q[:0]
	for _, st := range q {
		if st.conn != c {
			kept = append(kept, st)
		}
	}
	b.total -= len(q) - len(kept)
	clear(q[len(kept):])
	if len(kept) > 0 {
		b.queues[key] = kept
		return
	}
	delete(b.queues, key)
	for i, k := range b.turns {
		if k == key {
			b.turns = append(b.turns[:i], b.turns[i+1:]...)
			break
		}
	}
}

// close refuses further streams and resets those queued.
func (b *inbox) close() {
	b.mu.Lock()
	queues := b.queues
	b.closed, b.queues, b.turns, b.total = true, nil, nil, 0
	b.mu.Unlock()
	for _, q := range queues {
		for _, st := range q {
			st.Reset(CodeCancel)
		}
	}
	select {
	case b.ready <- struct{}{}:
	default:
	}
}

// AcceptStream returns the next stream a peer opened to this device, from
// any of the connections to it, taking each peer's in turn.
func (n *Network) AcceptStream(ctx context.Context) (*Stream, error) {
	for {
		st, ok, err := n.inbox.pop()
		if err != nil || ok {
			return st, err
		}
		select {
		case <-n.inbox.ready:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-n.done:
			return nil, ErrClosed
		}
	}
}

// setupConn readies a connection of the Network to one of its peers.
func (n *Network) setupConn(c *Conn, cfg *mux.Config) {
	c.mode = n.cfg.Compression
	n.observeConn(c, cfg)
	n.serveStreams(c, cfg)
	n.withExtensions(c, cfg)
	if c.sync != nil {
		cfg.Services[9] = func(st *mux.Stream) { n.serveRelayHints(c, st) }
	}
	// New streams to the peer now take another connection, or need one.
	cfg.OnGoAway = func() {
		n.peersMoved()
		n.wakePeers()
	}
}

// serveStreams routes the application streams c's peer opens to the inbox.
func (n *Network) serveStreams(c *Conn, cfg *mux.Config) {
	cfg.Services[0] = func(st *mux.Stream) {
		if !n.inbox.push(c.stream(st)) {
			st.Reset(mux.CodeRefused)
		}
	}
}

// OpenStream opens a stream to the device with key, over the best
// connection to it, connecting first if there is none. Owner Nodes are
// dialed at their endpoints, through other owners and through relays;
// members through the owners this device is connected to, which reach
// those connected to them; guests only while they are connected.
// WithCompression asks for the stream to be compressed.
func (n *Network) OpenStream(ctx context.Context, key Key, opts ...StreamOption) (result *Stream, resultErr error) {
	if n.cfg.Observer != nil {
		var end func(*Stream, error)
		ctx, end = n.openObserved(ctx, key, 0)
		defer func() { end(result, resultErr) }()
	}
	return n.openTo(ctx, key, func(c *Conn) (*Stream, error) {
		st, err := c.openStreamWith(ctx, 0, opts)
		if err != nil {
			return nil, err
		}
		return c.stream(st), nil
	})
}

// OpenExtensionStream opens a stream of an extension service to the
// device with key, over the best connection to it, connecting first if
// there is none, as OpenStream does. The rules of Conn.OpenExtensionStream
// hold on the connection chosen: this Network must declare an extension
// of service, and the device must be admitted (or a guest admitted with a
// share, for an extension that serves guests). Each call chooses again, so
// a caller that opens a stream per request follows the device across
// path changes.
func (n *Network) OpenExtensionStream(ctx context.Context, key Key, service byte, opts ...StreamOption) (result *Stream, resultErr error) {
	if n.cfg.Observer != nil {
		var end func(*Stream, error)
		ctx, end = n.openObserved(ctx, key, service)
		defer func() { end(result, resultErr) }()
	}
	if service < FirstExtensionService {
		return nil, ErrNotExtension
	}
	if n.extension(service) == nil {
		return nil, ErrNotExtension
	}
	return n.openTo(ctx, key, func(c *Conn) (*Stream, error) {
		return c.openExtensionStream(ctx, service, opts...)
	})
}

// testOpenChosen, set only by tests, is called with each connection
// openTo chooses, before it opens on it.
var testOpenChosen func(*Conn)

// openTo opens a stream with open on the best connection to key,
// connecting first if there is none. A connection may go away between
// choosing it and opening on it; the next choice is another.
func (n *Network) openTo(ctx context.Context, key Key, open func(*Conn) (*Stream, error)) (*Stream, error) {
	if key == n.cfg.Keypair.Public {
		return nil, ErrSelf
	}
	for range 3 {
		c := n.primary(key)
		if c == nil {
			var err error
			if c, err = n.connect(ctx, key); err != nil {
				return nil, err
			}
		}
		if testOpenChosen != nil {
			testOpenChosen(c)
		}
		n.pathUsed(key)
		st, err := open(c)
		if err == nil {
			return st, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !errors.Is(err, mux.ErrGoingAway) && !errors.Is(err, mux.ErrClosed) && !errors.Is(err, mux.ErrDrained) {
			select {
			case <-c.Done():
			default:
				return nil, err
			}
		}
	}
	return nil, ErrUnreachable
}

// pathClass ranks how a connection reaches its peer, as both ends see it:
// direct over a path of its own, forwarded through another Node, or
// through a relay.
func pathClass(c *Conn) int {
	switch {
	case c.second != "":
		return 0
	case c.peer.Relayed:
		return 1
	case c.peer.Forwarded:
		return 2
	default:
		return 3
	}
}

// outranks reports whether a is the better of two connections to the same
// peer. Both ends rank alike: by path class, then by handshake hash, which
// they share. Round-trip times are not used, since each end measures its
// own.
func outranks(a, b *Conn) bool {
	if ca, cb := pathClass(a), pathClass(b); ca != cb {
		return ca > cb
	}
	return bytes.Compare(a.hash, b.hash) > 0
}

// peerConnLocked reports whether c is a connection to a device of the
// Network, as opposed to a relay, a guest or a guest link, and still up:
// neither closed nor being revoked. Guests' connections carry their
// streams but are no path to a device.
func (n *Network) peerConnLocked(c *Conn) bool {
	if c.relay || c.guestLink || c.peer.Role == RoleGuest || c.revoking.Load() {
		return false
	}
	if _, ok := n.conns[c]; !ok {
		return false
	}
	select {
	case <-c.Done():
		return false
	default:
		return true
	}
}

// primary is the connection new streams to key open on: of those neither
// going away nor silent, the one measured clearly faster (PathRTT) if one
// was, and otherwise the best path, and of equal paths the newest. It is
// this end's choice alone; going away is what both ends agree on. A key
// several processes share, such as browser tabs, is reached at the one
// that connected last.
func (n *Network) primary(key Key) *Conn {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.primaryLocked(key)
}

func (n *Network) primaryLocked(key Key) *Conn {
	var chosen *Conn
	if p := n.paths[key]; p != nil {
		p.expire(time.Now())
		// Forget a failed choice before tracking another alternate. Otherwise
		// its stale guard can let the newest probe displace the live fallback.
		if p.chosen != nil && !n.usableLocked(p.chosen) {
			p.chosen, p.rival, p.lease, p.guardUntil = nil, nil, time.Time{}, time.Time{}
		}
		chosen = p.chosen
	}
	var best *Conn
	for c := range n.conns {
		if c.peer.Key != key || !n.usableLocked(c) || c.second != "" && c != chosen {
			continue
		}
		if c == chosen && !c.peer.Relayed {
			return c
		}
		if best == nil || pathClass(c) > pathClass(best) || pathClass(c) == pathClass(best) && c.order > best.order {
			best = c
		}
	}
	if chosen != nil && chosen.peer.Relayed && best != nil {
		if _, live := n.conns[chosen]; live && n.usableLocked(chosen) {
			p := n.paths[key]
			if best.peer.Relayed || !n.managed(chosen) && p.lease.IsZero() && p.guardUntil.IsZero() {
				return chosen
			}
			p.chosen, p.rival, p.lease, p.guardUntil = nil, nil, time.Time{}, time.Time{}
		}
	}
	return best
}

// maxDraining bounds the connections to one peer going away while they
// still carry streams: past it a better connection waits, closed, rather
// than cut what they carry. Idle ones end at once, and overdue ones,
// silent and kept only for what they carry (KeptIdleTimeout), do not
// count.
const maxDraining = 2

// retire has the connections to c's peer below the best go away. Between
// owner Nodes, each one process with its key, both ends rank all their
// connections alike and so keep the same one. Other devices may run as
// several processes sharing a key, such as browser tabs, each with its own
// connection: there only the side that dialed retires, and only the
// connections it made itself, below the best of all. Alternates aside: a
// Node-forwarded connection is its dialer's alone to retire, which keeps
// it, while it uses the peer, for its paths to be measured (PathRTT).
func (n *Network) retire(c *Conn) {
	key := c.peer.Key
	shared := c.peer.Role == RoleOwner && n.isOwner()
	n.mu.Lock()
	// A connection that has gone silent keeps nothing from going away: it
	// is most likely dead, and its probe will close it.
	var best, quiet *Conn
	var mine []*Conn
	busy := 0
	for c := range n.conns {
		if c.peer.Key != key || !n.peerConnLocked(c) {
			continue
		}
		own := shared || c.dialer
		switch {
		case c.sess.GoingAway():
			// One overdue, kept only for its streams, holds them
			// until its path comes back or KeptIdleTimeout: it must not
			// keep a working path from being taken meanwhile.
			if own && c.sess.StreamCount() > 0 && !c.sess.Overdue() {
				busy++
			}
		case silent(c):
			if own {
				mine = append(mine, c)
			}
			if quiet == nil || outranks(c, quiet) {
				quiet = c
			}
		default:
			if own {
				mine = append(mine, c)
			}
			// A better connection the peer made, such as a peer-to-peer
			// path it offered over this side's forwarded one, retires
			// those this side made too.
			if best == nil || outranks(c, best) {
				best = c
			}
		}
	}
	n.mu.Unlock()
	if best == nil {
		best = quiet
	}
	if best != nil {
		var retiring, kept []*Conn
		inUse := n.pathInUse(key)
		n.mu.Lock()
		var incumbent *Conn
		if p := n.paths[key]; p != nil && (time.Now().Before(p.guardUntil) || time.Now().Before(p.lease)) {
			incumbent = p.chosen
		}
		n.mu.Unlock()
		for _, other := range mine {
			switch {
			case other == best:
			case n.alternate(other, shared):
				// Measured paths: a Node-forwarded connection is the
				// dialer's to keep, as an alternate while this device
				// uses the peer, or to retire.
				if !other.dialer {
					break
				}
				if inUse || other == incumbent {
					kept = append(kept, other)
				} else {
					retiring = append(retiring, other)
				}
			default:
				retiring = append(retiring, other)
			}
		}
		// The one new streams take is kept, whatever else comes; then the
		// newest, as many as allowed.
		n.mu.Lock()
		var chosen *Conn
		if p := n.paths[key]; p != nil {
			p.expire(time.Now())
			chosen = p.chosen
		}
		n.mu.Unlock()
		slices.SortFunc(kept, func(a, b *Conn) int {
			if (a == chosen) != (b == chosen) {
				if a == chosen {
					return -1
				}
				return 1
			}
			return cmp.Compare(b.order, a.order)
		})
		if len(kept) > n.cfg.PathRTT.Alternates {
			retiring = append(retiring, kept[n.cfg.PathRTT.Alternates:]...)
			kept = kept[:n.cfg.PathRTT.Alternates]
		}
		for _, other := range retiring {
			if other.sess.StreamCount() > 0 && !other.sess.Overdue() {
				busy++
			}
		}
		if len(kept) > 0 {
			// Their idle ones are released as the paths are measured.
			n.mu.Lock()
			n.pathPeerLocked(key)
			n.mu.Unlock()
		}
		if best == c && busy > maxDraining {
			// Better, but taking it would leave too much going away. One
			// the peer made is the peer's to close; this side's wait.
			if shared || c.dialer {
				if c.observer != nil {
					c.terminalObserved("replaced")
				}
				_ = c.Close()
			}
		} else {
			for _, other := range retiring {
				if other.observer != nil {
					other.terminalObserved("replaced")
				}
				other.sess.GoAway()
			}
			if len(retiring) > 0 {
				n.peersMoved()
			}
		}
	}
}

// capPeer closes the connections to key past PeerConns, before a new one
// is probed or ranked, so that neither grows with them: first those that
// carry no stream, oldest first, then those that carry only streams whose
// loss does not matter, then those carrying one marked with Keep, silent
// or not, and the one new streams take and the best of all last.
func (n *Network) capPeer(key Key) {
	n.mu.Lock()
	var all, usable []*Conn
	for c := range n.conns {
		if c.peer.Key == key && n.peerConnLocked(c) {
			all = append(all, c)
			if !c.sess.GoingAway() && !silent(c) {
				usable = append(usable, c)
			}
		}
	}
	primary, best := n.primaryLocked(key), anchorOf(usable)
	n.mu.Unlock()
	if len(all) <= n.cfg.Limits.PeerConns {
		return
	}
	rank := func(c *Conn) int {
		switch {
		case c == primary || c == best:
			return 3
		case c.sess.KeptCount() > 0:
			return 2
		case c.sess.StreamCount() > 0:
			return 1
		}
		return 0
	}
	ranks := make(map[*Conn]int, len(all))
	for _, c := range all {
		ranks[c] = rank(c)
	}
	slices.SortFunc(all, func(a, b *Conn) int {
		return cmp.Or(cmp.Compare(ranks[a], ranks[b]), cmp.Compare(a.order, b.order))
	})
	for _, c := range all[:len(all)-n.cfg.Limits.PeerConns] {
		if n.cfg.Observer != nil {
			n.limitObserved("PeerConns", key)
			c.terminalObserved("replaced")
		}
		_ = c.Close()
	}
}

// dialing is one connection attempt to a peer, shared by every caller
// that needs it.
type dialing struct {
	ctx         context.Context
	acquisition uint64
	end         observe.EndFunc

	done chan struct{}
	c    *Conn
	err  error
}

// connect makes a connection to key, or joins one being made. The attempt
// runs to its own bounds, whatever happens to the caller that began it.
func (n *Network) connect(ctx context.Context, key Key) (result *Conn, resultErr error) {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil, ErrClosed
	}
	d := n.dialing[key]
	shared := d != nil
	if d == nil {
		d = &dialing{done: make(chan struct{}), ctx: context.Background()}
		if n.cfg.Observer != nil {
			d.acquisition = acquisitionIDs.Add(1)
			d.ctx, d.end = n.cfg.Observer.Start(d.ctx, observe.Op{Name: "keywire.connect", Root: true, Attrs: []observe.Attr{observe.S("peer", key.String()), observe.MS("reason", "open"), observe.I("acquisition", int64(d.acquisition))}})
		}
		n.dialing[key] = d
		go func() {
			defer close(d.done)
			completed := false
			if d.end != nil {
				defer func() {
					e := n.connectEnd(d.ctx, d.err)
					if !completed {
						e = observe.End{Class: observe.ClassError}
					}
					d.end(e)
				}()
			}
			defer func() { n.mu.Lock(); delete(n.dialing, key); n.mu.Unlock() }()
			d.c, d.err = n.dialPeerContext(d.ctx, key)
			completed = true
		}()
	}
	n.mu.Unlock()
	if n.cfg.Observer != nil {
		var end observe.EndFunc
		ctx, end = n.cfg.Observer.Start(ctx, observe.Op{Name: "keywire.connect.wait", Links: []context.Context{d.ctx}, Attrs: []observe.Attr{observe.S("peer", key.String()), observe.B("shared", shared), observe.I("acquisition", int64(d.acquisition))}})
		defer func() { end(n.waitEnd(ctx, resultErr)) }()
	}
	select {
	case <-d.done:
		return d.c, d.err
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-n.done:
		return nil, ErrClosed
	}
}

// Connect connects to the device with key at a WebSocket URL learned
// outside the roster, such as on the local network, for OpenStream to use.
// The connection stays only if it outranks those already there.
func (n *Network) Connect(ctx context.Context, url string, key Key) (resultErr error) {
	if n.cfg.Observer != nil {
		var end observe.EndFunc
		ctx, end = n.cfg.Observer.Start(ctx, observe.Op{Name: "keywire.connect", Attrs: []observe.Attr{observe.S("peer", key.String()), observe.MS("reason", "explicit"), observe.I("acquisition", int64(acquisitionIDs.Add(1)))}})
		defer func() { end(n.connectEnd(ctx, resultErr)) }()
	}
	if key == n.cfg.Keypair.Public {
		return ErrSelf
	}
	_, err := n.dial(ctx, url, key)
	return err
}
