package keywire

import (
	"context"
	"encoding/hex"
	"sync"

	"github.com/Bowl42/keywire/go/internal/mux"
)

func (n *Network) acceptForward(carrier *Conn, st *mux.Stream) {
	defer st.Reset(CodeCancel)
	release := sync.OnceFunc(func() { <-n.pending })
	c := n.forwardHandshakePath(st, carrier, release)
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

func (n *Network) forwardHandshakePath(st *mux.Stream, carrier *Conn, release func()) *Conn {
	ctx, cancel := context.WithTimeout(context.Background(), n.cfg.Limits.HandshakeTimeout)
	defer cancel()
	path := newFramedStream(st)
	first, err := path.ReadInto(ctx, nil)
	// A relay brings devices and guests; a Node, which forwards no guest,
	// devices alone.
	if err != nil || len(first) < headerSize || first[0] != wireVersion || first[1] != patternIK && (first[1] != patternGuest || !carrier.relay) {
		return nil
	}
	cfg := n.cfg
	cfg.guestStarted = release
	cfg.guestEpoch = n.guestRevocation
	hs, peer, err := acceptDevice(ctx, path, cfg, first[headerSize:], first[1])
	if err != nil {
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
	return n.track(c, true)
}
