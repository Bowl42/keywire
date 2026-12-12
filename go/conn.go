package keywire

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Bowl42/keywire/go/internal/compress"
	"github.com/Bowl42/keywire/go/internal/mux"
	"github.com/Bowl42/keywire/go/internal/noise"
	"github.com/Bowl42/keywire/go/internal/wspath"
	"github.com/Bowl42/keywire/go/observe"
	"github.com/coder/websocket"
)

// ResetError reports a stream aborted by either side.
type ResetError = mux.ResetError

// CodeCancel is the reset code for a stream abandoned without error.
const CodeCancel = mux.CodeCancel

// pathResetError ends a connection whose path, a stream of another
// connection through a relay or a Node, was reset: by the relay or Node
// as either leg ended, or by the far end as it closed. Its streams fail
// with it, which names the connection rather than the stream; it still
// unwraps to the *ResetError of the path.
type pathResetError struct{ err error }

func (e *pathResetError) Error() string {
	return "keywire: connection lost, its relayed or forwarded path was reset: " + e.err.Error()
}
func (e *pathResetError) Unwrap() error { return e.err }

// Conn is an authenticated, encrypted connection to one Peer.
type Conn struct {
	deliveryOnce sync.Once
	id           uint64
	observer     observe.Observer
	transport    string
	terminal     atomic.Pointer[string]
	endedAt      atomic.Pointer[time.Time]

	// tracked is closed once a Network keeps the connection, sets net and
	// has told its extensions; a connection it refuses is closed instead.
	tracked     chan struct{}
	peer        Peer
	relay       bool
	second      string
	via         string
	probing     atomic.Bool
	hintServing atomic.Bool
	order       uint64
	since       time.Time
	sess        *mux.Session
	sync        *rosterSync
	hash        []byte
	// dialer is set on the side that made the connection.
	dialer bool
	// net is the Network that keeps the connection, if one does.
	net                 *Network
	inviteAttempt       atomic.Bool
	guestLink           bool
	guestGrantee        Grantee
	guestServingNetwork NetworkID
	domain              Domain
	// revoking is set once the roster no longer admits the peer: the
	// connection then counts as gone, and closes after a last roster sync
	// (revoke).
	revoking atomic.Bool
	// revoked is closed once revoke's synchronous work is done: every
	// caller of revoke waits for it, the one that set revoking or not.
	// Made under linkMu as first needed (revokedChan).
	revoked chan struct{}
	// extensionStart is held for reading from an extension call's check
	// of revoking to its start, and taken by revoke once it set revoking
	// (startExtension).
	extensionStart sync.RWMutex
	// revokeGate, for tests, runs in the revoke that set revoking, before
	// its synchronous work.
	revokeGate func()
	// linked is what revoke runs before it returns (onRevoke), under
	// linkMu.
	linkMu  sync.Mutex
	linked  map[*revokeHook]struct{}
	suspect atomic.Bool
	// extensionStreams counts the extension streams being served, at most
	// Limits.ExtensionStreams.
	extensionStreams atomic.Int32
	// extensionsTold is set once the extensions are told of the
	// connection, under extensionsMu.
	extensionsMu   sync.Mutex
	extensionsTold bool
	// guestExtensions queues the extension streams the Node opens on a
	// guest's connection to it made with a share, for
	// AcceptExtensionStream; nil on any other connection.
	guestExtensions chan guestExtensionStream
	// pushing is set while a guest's revocation push is served on the
	// Node's side of its connection.
	pushing atomic.Bool
	// pusher pushes this guest connection's revocation set, on the guest's
	// side of a connection made with a share; nil on any other.
	pusher *guestPusher
	// features are those both sides stated in the handshake.
	features uint64
	// compression bounds the memory this side's compressing streams hold
	// (Limits.CompressionMemory).
	compression *compress.Budget
	// mode is Config.Compression; loopback is set where the handshake
	// established the connection as end-to-end loopback.
	mode     CompressionMode
	loopback bool
	// rtts are the round trips the Network measured, and pathUsed when
	// this side last sent new streams on it, or it was made; both under
	// the Network's mu.
	rtts     rttWindow
	pathUsed time.Time
	// retiring is set once under Network.mu when idle release commits to
	// GOAWAY. A stream arriving before GOAWAY drains without clearing it.
	retiring bool
}

func newConn(path msgPath, hs *noise.Handshake, peer Peer, dialer bool, l Limits, roster *Roster, setup ...func(*Conn, *mux.Config)) *Conn {
	send, recv := hs.Ciphers()
	rec := &records{path: path, send: send, recv: recv}
	// A method value made on every read would be allocated on every read.
	rec.get = rec.borrow
	c := &Conn{id: connectionIDs.Add(1), tracked: make(chan struct{}), peer: peer, hash: append([]byte(nil), hs.Hash()...), dialer: dialer,
		features: hs.Features, loopback: hs.Loopback, compression: compress.NewBudget(l.CompressionMemory, l.CompressionIdle)}
	switch path.(type) {
	case *rtcPath:
		c.transport = "webrtc"
	case *framedStream:
		c.transport = "stream"
	default:
		c.transport = "websocket"
	}
	cfg := mux.Config{
		Owner:          c,
		Dialer:         dialer,
		MaxStreams:     l.MaxStreams,
		AcceptBacklog:  l.AcceptBacklog,
		KeepAlive:      keepAliveFor(peer, l.KeepAlive),
		Timeout:        l.IdleTimeout,
		KeptTimeout:    l.KeptIdleTimeout,
		StallTimeout:   l.StallTimeout,
		ServiceTimeout: serviceTimeout,
		StreamWindow:   uint64(l.StreamWindow),
		ConnWindow:     uint64(l.ConnWindow),
		Encodings:      hs.Features&featureEncodings != 0,
	}
	if roster != nil && peer.Role != RoleGuest {
		c.sync = newRosterSync(roster)
		cfg.Services[1] = c.sync.serve
	}
	for _, configure := range setup {
		configure(c, &cfg)
	}
	if c.observer != nil {
		rec.terminal = c.terminalObserved
	}
	// The read loop hands c to handlers: it starts only once c holds its
	// session.
	c.sess = mux.Prepare(rec, cfg)
	c.sess.Start()
	if h := connStarted.Load(); h != nil {
		(*h)(c)
	}
	return c
}

// withOrigin records the configured origins a dialed or accepted connection
// came through. It runs before the read loop starts, so via and second are
// immutable from the moment the connection is published.
func withOrigin(via, second string) func(*Conn, *mux.Config) {
	return func(c *Conn, _ *mux.Config) { c.via, c.second = via, second }
}

// connStarted is a test seam: it runs once a connection's read loop has
// started, before newConn returns. Production never sets it.
var connStarted atomic.Pointer[func(*Conn)]

// Peer is the device at the other end.
func (c *Conn) Peer() Peer {
	p := c.peer
	if p.Guest != nil {
		g := *p.Guest
		g.Grant = bytes.Clone(g.Grant)
		p.Guest = &g
	}
	return p
}

// Primary reports whether new streams to the peer take this connection
// now, of those the Network keeps to it; others are extra paths, such as
// alternates being measured (Config.PathRTT). A connection no Network
// keeps is its peer's only one.
func (c *Conn) Primary() bool {
	n := c.net
	if n == nil {
		return true
	}
	return n.primary(c.peer.Key) == c
}

// RTT returns this connection's smoothed round-trip time, or zero until measured.
func (c *Conn) RTT() time.Duration { return c.sess.RTT() }

// OpenStream opens a stream on this connection alone. Connections a
// Network keeps take Network.OpenStream instead, which chooses among them.
func (c *Conn) OpenStream(ctx context.Context, opts ...StreamOption) (result *Stream, resultErr error) {
	if c.observer != nil {
		var end observe.EndFunc
		ctx, end = c.observer.Start(ctx, observe.Op{Name: "keywire.stream.open", Attrs: []observe.Attr{observe.S("peer", c.peer.Key.String()), observe.MS("service", "0")}})
		defer func() {
			e := observationEnd(ctx, resultErr)
			if result != nil {
				e.Attrs = append(e.Attrs, observe.S("stream", result.streamAttr()))
			}
			end(e)
		}()
	}

	st, err := c.openStreamWith(ctx, 0, opts)
	if err != nil {
		return nil, err
	}
	return c.stream(st), nil
}

// Compression reports whether streams of this connection can be
// compressed: both sides stated the feature in the handshake.
func (c *Conn) Compression() bool { return c.features&featureEncodings != 0 }

// Loopback reports whether the handshake established the connection as
// end-to-end loopback: both devices on this host, over one socket from
// one to the other, not through a relay, forwarder, tunnel or proxy
// (spec/compression.md, Loopback). Under CompressAuto, this device
// compresses nothing it sends on such a connection.
func (c *Conn) Loopback() bool { return c.loopback }

// AcceptStream returns the next stream the peer opens on this connection.
// On a connection a Network keeps, streams come to Network.AcceptStream
// instead.
func (c *Conn) AcceptStream(ctx context.Context) (*Stream, error) {
	st, err := c.sess.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return c.stream(st), nil
}

// Close closes the connection and its streams at once. It always returns
// nil.
func (c *Conn) Close() error {
	if c.observer != nil {
		c.terminalObserved("closed")
	}
	c.sess.Close()
	return nil
}

// Done is closed once the connection has closed, from either side.
func (c *Conn) Done() <-chan struct{} { return c.sess.Done() }

// Err reports why the connection closed.
func (c *Conn) Err() error { return c.sess.Err() }

// records encrypts each mux record into one path message, in place. It
// borrows a read buffer for each record, and gives it back when the next
// is read: an idle connection holds none.
type records struct {
	terminal func(string)

	path       msgPath
	send, recv *noise.Cipher
	buf        *[]byte // lent for the last record read
	get        func() []byte
}

func (r *records) ReadRecord(ctx context.Context) ([]byte, error) {
	if r.buf != nil {
		wireBufs.Put(r.buf)
		r.buf = nil
	}
	var b []byte
	var err error
	if p, ok := r.path.(pooledReader); ok {
		b, err = p.ReadPooled(ctx, r.get)
	} else {
		b, err = r.path.ReadInto(ctx, r.borrow())
	}
	if err != nil {
		var reset *mux.ResetError
		pathReset := errors.As(err, &reset) && reset.Remote
		if pathReset {
			err = &pathResetError{err}
		}
		if r.terminal != nil {
			reason := "transport"
			switch {
			case pathReset:
				reason = "path_reset"
			case errors.Is(err, wspath.ErrReplaced):
				reason = "replaced"
			case errors.Is(err, wspath.ErrIncompatibleVersion):
				reason = "protocol"
			case errors.Is(err, io.EOF), websocket.CloseStatus(err) == websocket.StatusNormalClosure, websocket.CloseStatus(err) == websocket.StatusGoingAway:
				reason = "remote_closed"
			}
			r.terminal(reason)
		}
		return nil, err
	}
	plain, err := r.recv.Decrypt(b[:0], nil, b)
	if r.terminal != nil && err != nil {
		r.terminal("protocol")
	}
	return plain, err
}

func (r *records) borrow() []byte {
	r.buf = wireBufs.Get().(*[]byte)
	return (*r.buf)[:0]
}

func (r *records) WriteRecord(ctx context.Context, b []byte) error {
	ct, err := r.send.Encrypt(b[:0], nil, b)
	if err != nil {
		return err
	}
	return r.path.Write(ctx, ct)
}

func (r *records) Close() error { return r.path.Close() }
