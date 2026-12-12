package keywire

import (
	"context"
	"encoding/hex"
	"sync"

	"github.com/Bowl42/keywire/go/internal/mux"
	"github.com/Bowl42/keywire/go/observe"
)

func (n *Network) acceptForward(carrier *Conn, st *mux.Stream, transit bool) {
	defer st.Reset(CodeCancel)
	release := sync.OnceFunc(func() { <-n.pending })
	c := n.forwardHandshakePath(st, carrier, release, transit)
	release()
	if c == nil {
		return
	}
	defer func() { _ = c.Close() }()
	select {
	case <-c.Done():
	case <-carrier.Done():
	case <-n.done:
	}
}

func (n *Network) forwardHandshakePath(st *mux.Stream, carrier *Conn, release func(), transit bool) (result *Conn) {
	ctx := context.Background()
	var failure error
	if n.cfg.Observer != nil {
		var end observe.EndFunc
		route := "forwarded"
		if carrier.relay {
			route = "relayed"
		}
		ctx, end = n.startObserved(ctx, observe.Op{Name: "keywire.accept", Attrs: []observe.Attr{observe.MS("route", route), observe.MS("transport", "stream")}})
		defer func() {
			e := n.acceptEnd(ctx, failure)
			if result != nil {
				e.Attrs = append(e.Attrs, observe.S("peer", result.peer.Key.String()))
			} else if failure == nil {
				e.Class = observe.ClassRefused
			}
			end(e)
		}()
	}
	ctx, cancel := context.WithTimeout(ctx, n.cfg.Limits.HandshakeTimeout)
	defer cancel()
	path := newFramedStream(st)
	// It carries a whole connection.
	st.Keep()
	first, err := path.ReadInto(ctx, nil)
	// A relay brings devices and guests; a Node, which forwards no guest,
	// devices alone.
	if err != nil || len(first) < headerSize || first[0] != wireVersion || first[1] != patternIK && (first[1] != patternGuest || !carrier.relay) {
		failure = err
		if failure == nil {
			failure = mux.ErrProtocol
		}
		return nil
	}
	cfg := n.cfg
	cfg.guestStarted = release
	cfg.guestEpoch = n.guestRevocation
	hs, peer, err := acceptDevice(ctx, path, cfg, first[headerSize:], first[1])
	if err != nil {
		failure = err
		return nil
	}
	if transit && peer.Role != RoleOwner && (peer.Guest == nil || !peer.Guest.shared || !peer.Grantee().Anonymous) {
		releaseGuest(cfg, peer)
		return nil
	}
	peer.Forwarded = true
	peer.Relayed = carrier.relay
	c := n.acceptedConn(path, hs, peer)
	if carrier.relay {
		c.via = carrier.via
	} else {
		key := carrier.Peer().Key
		c.via = hex.EncodeToString(key[:])
	}
	if transit {
		c.via = n.cfg.Transit.First.URL
		c.second = carrier.via
	}
	return n.track(c, true)
}
