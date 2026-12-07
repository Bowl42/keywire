package keywire

import (
	"context"
	"fmt"
)

// dialPeer connects to the device with key. An owner Node is dialed at
// its endpoints, through other owners this device is connected to, and
// through its relays; a member, which has no address, through the owners
// alone. It runs to its own bounds, ending early only if the Network
// closes.
func (n *Network) dialPeer(key Key) (*Conn, error) {
	return n.dialPeerContext(context.Background(), key)
}

func (n *Network) dialPeerContext(base context.Context, key Key) (*Conn, error) {
	ctx, cancel := context.WithCancel(base)
	defer cancel()
	go func() {
		select {
		case <-n.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	owners := n.cfg.Roster.Owners()
	var target Owner
	found := false
	for _, owner := range owners {
		if owner.NoiseKey == key {
			target, found = owner, true
		}
	}
	if !found {
		if _, _, ok := n.cfg.Roster.Admit(key); !ok {
			// Guests are reached over the connections they make.
			return nil, fmt.Errorf("%w: %s is not connected, and no device the roster admits", ErrUnreachable, key)
		}
		c, err := n.dialMember(ctx, key)
		if err != nil {
			select {
			case <-n.done:
				return nil, ErrClosed
			default:
			}
		}
		return c, err
	}
	if target.Conflict {
		return nil, ErrConflictedNode
	}
	node := target.Node
	var candidates []candidate
	for _, endpoint := range target.Endpoints {
		candidates = append(candidates, candidate{dial: func(ctx context.Context) (*Conn, error) {
			return n.dialEndpoint(ctx, endpoint, key)
		}})
	}
	for _, via := range n.forwarders(key) {
		candidates = append(candidates, candidate{indirect: true, dial: func(ctx context.Context) (*Conn, error) {
			return n.dialVia(ctx, via, key)
		}})
	}
	for _, url := range n.ownerRelays(target) {
		candidates = append(candidates, candidate{indirect: true, relay: true, dial: func(ctx context.Context) (*Conn, error) {
			return n.dialRelayed(ctx, url, node)
		}})
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrUnreachable, node)
	}
	c, err := racePaths(ctx, candidates, n.cfg.Observer != nil)
	if err != nil {
		select {
		case <-n.done:
			return nil, ErrClosed
		default:
		}
		return nil, fmt.Errorf("%w: %s: %w", ErrUnreachable, node, err)
	}
	return c, nil
}

func (n *Network) dialEndpoint(ctx context.Context, url string, key Key) (*Conn, error) {
	if n.cfg.peerOptions != nil && n.cfg.peerOptions.dial != nil {
		return n.cfg.peerOptions.dial(ctx, url, key)
	}
	return n.dial(ctx, url, key)
}
