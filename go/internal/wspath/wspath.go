// Package wspath carries transport messages as binary WebSocket messages.
package wspath

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strings"

	"github.com/Bowl42/keywire/go/dialpolicy"
	"github.com/coder/websocket"
)

// Subprotocol names the transport version on the wire.
const Subprotocol = "keywire.v1"

// versionPrefix begins the subprotocol of every keywire version.
const versionPrefix = "keywire.v"

// StatusIncompatible closes a WebSocket whose client offered another
// keywire version and not this one.
const StatusIncompatible websocket.StatusCode = 4002

// statusReplaced closes a registration that a newer one with the same key
// took over.
const statusReplaced websocket.StatusCode = 4001

// ErrReplaced is read once the other end closed with statusReplaced.
var ErrReplaced = errors.New("another process registered with the same key")

// ErrIncompatibleVersion is read or written once the other end closed
// with StatusIncompatible: it speaks another keywire version.
var ErrIncompatibleVersion = errors.New("keywire: incompatible version: the peer speaks another keywire version")

// closed maps a close the other end gave a meaning to onto its error.
func closed(err error) error {
	switch websocket.CloseStatus(err) {
	case statusReplaced:
		return ErrReplaced
	case StatusIncompatible:
		return ErrIncompatibleVersion
	}
	return err
}

// Conn is one WebSocket; local and remote are its TCP socket's addresses,
// as this side sees them, where it knows them.
type Conn struct {
	ws            *websocket.Conn
	local, remote netip.AddrPort
}

// Loopback reports the socket's addresses, local then remote, if both are
// loopback addresses: the connection runs over a socket on this host,
// though perhaps to a relay or forwarder here rather than to the peer.
func (c *Conn) Loopback() (local, remote netip.AddrPort, ok bool) {
	if !c.local.IsValid() || !c.remote.IsValid() || !c.local.Addr().IsLoopback() || !c.remote.Addr().IsLoopback() {
		return netip.AddrPort{}, netip.AddrPort{}, false
	}
	return c.local, c.remote, true
}

// addrPort is a's address and port, if a is a TCP address.
func addrPort(a net.Addr) netip.AddrPort {
	if t, ok := a.(*net.TCPAddr); ok {
		return t.AddrPort()
	}
	return netip.AddrPort{}
}

// Accept upgrades a request. Any origin is allowed: peers authenticate with
// Noise, not with browser credentials, and nothing is gained by a page
// connecting that could not be done by any other program.
func Accept(w http.ResponseWriter, r *http.Request, maxMessage int) (*Conn, error) {
	return AcceptProtocol(w, r, maxMessage, Subprotocol)
}

func AcceptProtocol(w http.ResponseWriter, r *http.Request, maxMessage int, protocol string) (*Conn, error) {
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols:       []string{protocol},
		InsecureSkipVerify: true,
	})
	if err != nil {
		return nil, err
	}
	if ws.Subprotocol() != protocol {
		_ = ws.Close(websocket.StatusProtocolError, "unsupported subprotocol")
		return nil, errors.New("wspath: client did not offer " + protocol)
	}
	ws.SetReadLimit(int64(maxMessage))
	c := &Conn{ws: ws}
	// The request's socket: what a reverse proxy in front of this side
	// would be, not the peer.
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		c.local = addrPort(a)
	}
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		c.remote = ap
	}
	return c, nil
}

// RefuseOtherVersion takes a request whose client offered another keywire
// version's subprotocol and not Subprotocol: it accepts the WebSocket with
// the first such one offered, closes it at once with StatusIncompatible,
// and reports true. It writes nothing for any other request.
func RefuseOtherVersion(w http.ResponseWriter, r *http.Request) bool {
	var other string
	for _, v := range r.Header.Values("Sec-WebSocket-Protocol") {
		for p := range strings.SplitSeq(v, ",") {
			switch p = strings.TrimSpace(p); {
			case p == Subprotocol:
				return false
			case other == "" && isVersion(p):
				other = p
			}
		}
	}
	if other == "" {
		return false
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols:       []string{other},
		InsecureSkipVerify: true,
	})
	if err == nil {
		_ = ws.Close(StatusIncompatible, "incompatible version")
	}
	return true
}

// isVersion reports whether p names a keywire version: versionPrefix and
// 1 to 9 decimal digits.
func isVersion(p string) bool {
	n, ok := strings.CutPrefix(p, versionPrefix)
	return ok && n != "" && len(n) <= 9 && !strings.ContainsFunc(n, func(r rune) bool { return r < '0' || r > '9' })
}

// Dial connects to url offering Subprotocol, which the server must choose.
func Dial(ctx context.Context, url string, maxMessage int) (*Conn, error) {
	return DialProtocol(ctx, url, maxMessage, Subprotocol)
}

func DialProtocol(ctx context.Context, url string, maxMessage int, protocol string) (*Conn, error) {
	// The socket the upgrade went over: to a proxy, where one is used.
	var local, remote netip.AddrPort
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		local, remote = addrPort(info.Conn.LocalAddr()), addrPort(info.Conn.RemoteAddr())
	}})
	client, cleanup, err := dialpolicy.HTTPClient(ctx, http.DefaultClient)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	ws, resp, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{protocol}})
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	if ws.Subprotocol() != protocol {
		_ = ws.CloseNow()
		return nil, errors.New("wspath: server did not accept " + protocol)
	}
	ws.SetReadLimit(int64(maxMessage))
	return &Conn{ws: ws, local: local, remote: remote}, nil
}

// ReadInto reads the next message into buf, reusing its capacity.
func (c *Conn) ReadInto(ctx context.Context, buf []byte) ([]byte, error) {
	return c.ReadPooled(ctx, func() []byte { return buf })
}

// ReadPooled reads the next message into the buffer get returns, which it
// asks for only once the message begins to arrive.
func (c *Conn) ReadPooled(ctx context.Context, get func() []byte) ([]byte, error) {
	typ, r, err := c.ws.Reader(ctx)
	if err != nil {
		return nil, closed(err)
	}
	if typ != websocket.MessageBinary {
		return nil, errors.New("wspath: text message")
	}
	buf := get()[:0]
	for {
		if len(buf) == cap(buf) {
			buf = append(buf, 0)[:len(buf)]
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err == io.EOF {
			return buf, nil
		}
		if err != nil {
			return nil, closed(err)
		}
	}
}

func (c *Conn) Read(ctx context.Context) ([]byte, error) { return c.ReadInto(ctx, nil) }

func (c *Conn) Write(ctx context.Context, b []byte) error {
	return closed(c.ws.Write(ctx, websocket.MessageBinary, b))
}

func (c *Conn) Close() error { return c.ws.CloseNow() }

// CloseReplaced tells the other end that a newer registration replaced this
// one, waiting a few seconds at most for it to answer.
func (c *Conn) CloseReplaced() error { return c.ws.Close(statusReplaced, "replaced") }
