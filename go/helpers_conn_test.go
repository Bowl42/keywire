package keywire

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

// conn returns a connection to the owner Node node, as OpenStream would
// choose or make one.
func (n *Network) conn(ctx context.Context, node NodeID) (*Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var owner Owner
	ok := false
	for _, o := range n.cfg.Roster.Owners() {
		if o.Node == node {
			owner, ok = o, true
		}
	}
	switch {
	case !ok:
		return nil, ErrNotAdmitted
	case owner.NoiseKey == n.cfg.Keypair.Public:
		return nil, ErrSelf
	case owner.Conflict:
		return nil, ErrConflictedNode
	}
	if c := n.primary(owner.NoiseKey); c != nil {
		return c, nil
	}
	return n.connect(ctx, owner.NoiseKey)
}

var acceptedConns = struct {
	sync.Mutex
	seen map[*Conn]bool
}{seen: map[*Conn]bool{}}

// acceptConn returns, in the order they came, the connections n keeps
// that no earlier call returned.
func (n *Network) acceptConn(ctx context.Context) (*Conn, error) {
	for {
		n.mu.Lock()
		var fresh []*Conn
		for c := range n.conns {
			if !c.relay && !c.guestLink {
				fresh = append(fresh, c)
			}
		}
		n.mu.Unlock()
		slices.SortFunc(fresh, func(a, b *Conn) int { return int(a.order) - int(b.order) })
		acceptedConns.Lock()
		for _, c := range fresh {
			if !acceptedConns.seen[c] {
				acceptedConns.seen[c] = true
				acceptedConns.Unlock()
				return c, nil
			}
		}
		acceptedConns.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-n.done:
			return nil, ErrClosed
		case <-time.After(time.Millisecond):
		}
	}
}

// acceptStream takes the next stream c's Network accepts, which must have
// come over c; on a connection no Network keeps, the next c accepts.
func (c *Conn) acceptStream(ctx context.Context) (*Stream, error) {
	if c.net == nil {
		return c.AcceptStream(ctx)
	}
	st, err := c.net.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	if st.conn != c {
		return nil, errors.New("stream came over another connection")
	}
	return st, nil
}

// pairedConn is the connection a pairing left n with to key.
func pairedConn(t *testing.T, n *Network, key Key) *Conn {
	t.Helper()
	c := n.primary(key)
	if c == nil {
		t.Fatal("pairing left no connection")
	}
	return c
}
