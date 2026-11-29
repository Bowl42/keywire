package keywire

import (
	"context"
	"sync"

	"github.com/Bowl42/keywire/go/internal/mux"
)

// acceptRelayPairing takes an invite pairing, or with knock a knock, from a
// device the relay let in only for that; any other pattern ends it. Once
// paired, the connection is the device's like any it makes through the
// relay.
func (n *Network) acceptRelayPairing(carrier *Conn, st *mux.Stream, knock bool) {
	defer st.Reset(CodeCancel)
	release := sync.OnceFunc(func() { <-n.pending })
	c := n.relayPairing(carrier, st, knock)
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

func (n *Network) relayPairing(carrier *Conn, st *mux.Stream, knock bool) *Conn {
	// The pairing waits for a person while the relay and this Node last.
	base, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-carrier.Done():
		case <-n.done:
		case <-base.Done():
		}
		cancel()
	}()
	ctx, cancelHandshake := context.WithTimeout(base, n.cfg.Limits.HandshakeTimeout)
	defer cancelHandshake()
	path := newFramedStream(st)
	first, err := path.ReadInto(ctx, nil)
	if err != nil || len(first) < headerSize || first[0] != wireVersion {
		return nil
	}
	if knock != (first[1] == patternKnock) || !n.relayPairs(first[1]) {
		return nil
	}
	hs, peer, err := acceptPair(ctx, base, path, n.cfg, first[headerSize:], first[1], knock, true)
	if err != nil {
		return nil
	}
	peer.Forwarded, peer.Relayed = true, true
	c := n.acceptedConn(path, hs, peer)
	c.via = carrier.via
	return n.track(c, true)
}
