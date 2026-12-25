package keywire

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/openvandra/keywire/go/internal/mux"
	"github.com/openvandra/keywire/go/observe"
)

// Services FirstExtensionService to LastExtensionService are kept for
// extensions: protocols a package other than keywire serves on the
// connections between a Network's devices. keywire itself serves none of
// them; services below FirstExtensionService are the core's (spec/mux.md).
const (
	FirstExtensionService = mux.CoreServices
	LastExtensionService  = 255
)

// Extension serves one extension service on the connections between a
// Network's admitted devices, and if it opts in (Guests), on the
// connections of the Network's guests admitted with a share. Pass it to New
// as one of Config.Extensions.
type Extension struct {
	// Service is the service it claims, FirstExtensionService to
	// LastExtensionService, one extension each.
	Service byte
	// Attach, if set, is called once by New, last, after New has checked
	// all of Config and started watching the roster, with the Network's
	// static key and a RoleFeed of this device's own role for this
	// extension alone; no connection reaches the extension before every
	// Attach has returned. Its error fails New, which then ends every feed
	// it made, so extensions already attached see theirs end.
	Attach func(a Attachment) error
	// Serve handles a stream of the service the peer opened, while both
	// devices are admitted, or the peer is a guest it serves (Guests); it
	// owns st, and must close or reset it. A stream opened otherwise is
	// reset with code 1 before Serve sees it. Each call runs on a
	// goroutine of its own, after Connected; at most
	// Limits.ExtensionStreams at once on one connection, all extensions
	// together, past which a stream is reset with code 1. Required.
	Serve func(c *Conn, st *Stream)
	// Connected, if set, is called as a connection to an admitted device is
	// established, or at its first stream if the device was admitted only
	// later, with dialer set on the side that made it; and with Guests, as
	// a connection of a guest admitted with a share is; before Serve sees
	// any of its streams. It may not block. Once a revocation of the
	// connection's peer has returned (Roster.Grant, Roster.Apply), no
	// further Connected or Serve call is let through for it, and the
	// extensions not yet told of it are not; one let through just before
	// may begin just after, and finds the connection's streams failed.
	Connected func(c *Conn, dialer bool)
	// Ended, if set, is called as a connection Connected was called for
	// ends. It may not block.
	Ended func(c *Conn)
	// Guests has the extension serve guests admitted with a share as well:
	// Serve is handed their streams, whose Peer has Role RoleGuest and
	// Guest set, with the share's grant, and decides from them what each
	// guest may do; Connected and Ended are called for their connections,
	// and OpenExtensionStream opens the service to them. Guests admitted
	// only to redeem an invite are refused all the same. Off by default:
	// the service is refused to every guest.
	Guests bool
}

// checkExtensions refuses extensions that do not claim one extension
// service each, or lack Serve. It attaches none: New does, last.
func checkExtensions(exts []Extension) error {
	var claimed [LastExtensionService + 1]bool
	for _, e := range exts {
		if e.Service < FirstExtensionService {
			return fmt.Errorf("keywire: extension service %d is not one of %d to %d", e.Service, FirstExtensionService, LastExtensionService)
		}
		if claimed[e.Service] {
			return fmt.Errorf("keywire: extension service %d is claimed twice", e.Service)
		}
		if e.Serve == nil {
			return errors.New("keywire: an extension needs Serve")
		}
		claimed[e.Service] = true
	}
	return nil
}

// extension is the extension that claims service, if one does.
func (n *Network) extension(service byte) *Extension {
	for i := range n.cfg.Extensions {
		if n.cfg.Extensions[i].Service == service {
			return &n.cfg.Extensions[i]
		}
	}
	return nil
}

// extensionTable routes the extension services of every connection of n
// to an admitted device, or with guests, those of the extensions that
// serve guests on every connection of a guest admitted with a share: one
// table, shared, made before any connection; nil if it would route none.
func (n *Network) extensionTable(guests bool) *mux.ExtensionTable {
	var t *mux.ExtensionTable
	for i := range n.cfg.Extensions {
		e := &n.cfg.Extensions[i]
		if guests && !e.Guests {
			continue
		}
		if t == nil {
			t = new(mux.ExtensionTable)
		}
		t.Set(e.Service, func(owner any, st *mux.Stream) {
			// It runs on the read loop, which a Serve reading st would
			// block: Serve takes a goroutine of its own, from a bounded
			// count.
			c := owner.(*Conn)
			if c.extensionStreams.Add(1) > int32(n.cfg.Limits.ExtensionStreams) {
				if n.cfg.Observer != nil {
					n.limitObserved("ExtensionStreams", c.peer.Key)
				}
				c.extensionStreams.Add(-1)
				st.Reset(mux.CodeRefused)
				return
			}
			go func() {
				defer c.extensionStreams.Add(-1)
				// The peer may open it before the Network keeps the
				// connection.
				select {
				case <-c.tracked:
				case <-c.Done():
					st.Reset(mux.CodeRefused)
					return
				}
				// A connection being revoked serves nothing more, nor
				// one revoked while its extensions were told of it.
				if c.revoking.Load() || !n.connectExtensions(c) || !c.startExtension() {
					st.Reset(mux.CodeRefused)
					return
				}
				e.Serve(c, c.stream(st))
			}()
		})
	}
	return t
}

// withExtensions has a connection of n serve n's extensions, or if its
// peer is a guest admitted with a share, those that serve guests.
func (n *Network) withExtensions(c *Conn, cfg *mux.Config) {
	switch {
	case c.peer.Role != RoleGuest:
		cfg.Extensions = n.extensions
	case c.peer.Guest.shared:
		cfg.Extensions = n.guestExtensions
	}
}

// servesExtensions reports whether n's extensions run on c now: both
// devices are admitted, or the peer is a guest admitted with a share, for
// the extensions that serve guests.
func (c *Conn) servesExtensions() bool {
	if c.peer.Role == RoleGuest {
		return c.net != nil && c.peer.Guest.shared
	}
	_, _, ok := c.Admitted()
	return ok
}

// connectExtensions tells n's extensions of c, established, and of its end,
// once they run on it, and reports whether they do. Track asks first; a
// stream of a peer admitted only later asks again.
func (n *Network) connectExtensions(c *Conn) bool {
	if !c.servesExtensions() {
		return false
	}
	c.extensionsMu.Lock()
	defer c.extensionsMu.Unlock()
	if c.extensionsTold {
		return true
	}
	c.extensionsTold = true
	guest := c.peer.Role == RoleGuest
	for _, e := range n.cfg.Extensions {
		if guest && !e.Guests {
			continue
		}
		// A revocation, even one an earlier Connected made, tells no
		// further extension.
		if !c.startExtension() {
			return false
		}
		if e.Connected != nil {
			e.Connected(c, c.dialer)
		}
		if e.Ended != nil {
			c.sess.AfterClose(func() { e.Ended(c) })
		}
	}
	return true
}

// startExtension reports whether an extension's Connected or Serve call
// for c may go ahead: c is not being revoked. It is the boundary of a
// revocation: revoke, before it returns, waits for any caller inside this
// check, so that once revoke returns no further call is let through. A
// call let through just before may still begin just after; like calls
// already running, it finds the connection's streams failed and nothing
// more delivered.
func (c *Conn) startExtension() bool {
	c.extensionStart.RLock()
	defer c.extensionStart.RUnlock()
	return !c.revoking.Load()
}

// Admitted reports the roles this device and the peer hold in the Network
// now, and whether both are admitted to it. A guest is never admitted, nor
// is a Node to its guest, nor a connection no Network keeps.
func (c *Conn) Admitted() (local, remote Role, ok bool) {
	if c.net == nil || c.peer.Role == RoleGuest || c.guestLink {
		return 0, 0, false
	}
	local, _, lok := c.net.cfg.Roster.Admit(c.net.cfg.Keypair.Public)
	remote, _, rok := c.net.cfg.Roster.Admit(c.peer.Key)
	return local, remote, lok && rok
}

// AdmittedPeer is the peer as the roster has it now, where Peer is as it
// connected: its role, name, Node and application may have changed since. It
// is false where Admitted is, the peer then as it connected.
func (c *Conn) AdmittedPeer() (Peer, bool) {
	p := c.Peer()
	if _, _, ok := c.Admitted(); !ok {
		return p, false
	}
	now, ok := c.net.cfg.Roster.admitted(c.peer.Key)
	if !ok {
		return p, false
	}
	p.Role, p.Name, p.Node, p.App = now.Role, now.Name, now.Node, now.App
	return p, true
}

// OpenExtensionStream opens a stream of an extension service on this
// connection, which must be one of a Network's to an admitted device whose
// extensions claim service, or to a guest admitted with a share, whose
// extension of service serves guests (Extension.Guests). On a guest's
// connection to a Node, made with a share, it opens any extension service:
// what the guest speaks is its own choice, and the Node refuses a service
// it does not serve guests.
func (c *Conn) OpenExtensionStream(ctx context.Context, service byte, opts ...StreamOption) (result *Stream, resultErr error) {
	if c.observer != nil {
		var end observe.EndFunc
		ctx, end = c.observer.Start(ctx, observe.Op{Name: "keywire.stream.open", Attrs: []observe.Attr{observe.S("peer", c.peer.Key.String()), observe.MS("service", strconv.Itoa(int(service)))}})
		defer func() {
			e := observationEnd(ctx, resultErr)
			if result != nil {
				e.Attrs = append(e.Attrs, observe.S("stream", result.streamAttr()))
			}
			end(e)
		}()
	}
	return c.openExtensionStream(ctx, service, opts...)
}
func (c *Conn) openExtensionStream(ctx context.Context, service byte, opts ...StreamOption) (*Stream, error) {
	if service < FirstExtensionService {
		return nil, ErrNotExtension
	}
	if c.guestLink {
		if c.guestExtensions == nil {
			return nil, ErrNotExtension
		}
	} else {
		if c.net == nil {
			return nil, ErrNotExtension
		}
		e := c.net.extension(service)
		if e == nil || c.peer.Role == RoleGuest && !e.Guests || !c.servesExtensions() {
			return nil, ErrNotExtension
		}
	}
	st, err := c.openStreamWith(ctx, service, opts)
	if err != nil {
		return nil, err
	}
	return c.stream(st), nil
}

// guestExtensionStream is an extension stream a Node opened to its guest,
// waiting for AcceptExtensionStream.
type guestExtensionStream struct {
	service byte
	st      *mux.Stream
}

// guestLinkExtensions routes every extension service of a guest's
// connection to a Node, made with a share, to the connection's queue.
var guestLinkExtensions = func() *mux.ExtensionTable {
	t := new(mux.ExtensionTable)
	for s := FirstExtensionService; s <= LastExtensionService; s++ {
		service := byte(s)
		t.Set(service, func(owner any, st *mux.Stream) {
			// It runs on the read loop: a full queue refuses rather than
			// waits.
			select {
			case owner.(*Conn).guestExtensions <- guestExtensionStream{service, st}:
			default:
				c := owner.(*Conn)
				if c.observer != nil {
					c.observer.Event(context.Background(), observe.Event{Name: "keywire.limit", Attrs: []observe.Attr{observe.MS("limit", "ExtensionStreams"), observe.S("peer", c.peer.Key.String())}})
				}
				st.Reset(mux.CodeRefused)
			}
		})
	}
	return t
}()

// withGuestExtensions has c, a guest's connection to a Node made with a
// share, queue the extension streams the Node opens, at most limit.
func withGuestExtensions(limit int) func(*Conn, *mux.Config) {
	return func(c *Conn, cfg *mux.Config) {
		c.guestExtensions = make(chan guestExtensionStream, limit)
		cfg.Extensions = guestLinkExtensions
	}
}

// AcceptExtensionStream returns the next extension stream the Node opened
// on this connection, a guest's to it made with a share, and its service.
// It is how a guest serves extensions, having no Network's extensions run
// on its connections to Nodes: at most Limits.ExtensionStreams wait to be
// taken, past which a stream is reset with code 1. The caller owns the
// stream, and resets one of a service it does not speak.
func (c *Conn) AcceptExtensionStream(ctx context.Context) (*Stream, byte, error) {
	if c.guestExtensions == nil {
		return nil, 0, ErrNotExtension
	}
	select {
	case in := <-c.guestExtensions:
		return c.stream(in.st), in.service, nil
	case <-ctx.Done():
		return nil, 0, ctx.Err()
	case <-c.Done():
		return nil, 0, c.sess.Err()
	}
}
