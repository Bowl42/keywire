package keywire

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

const probeTimeout = 3 * time.Second

func (n *Network) probeConns(conns []*Conn) {
	var probes []*Conn
	for _, c := range conns {
		if c.probing.CompareAndSwap(false, true) {
			probes = append(probes, c)
		}
	}
	slots := make(chan struct{}, 4)
	// Mark the whole batch before any completion can retire a fallback.
	for _, c := range probes {
		go func() {
			slots <- struct{}{}
			err := c.sess.Probe(context.Background(), probeTimeout)
			<-slots
			c.probing.Store(false)
			if err != nil {
				n.wakePeers()
				select {
				case n.relays.wake <- struct{}{}:
				default:
				}
			}
		}()
	}
}

// probePeer checks that the connections to newest's peer made before it
// still answer, which closes those that do not, and then has the worse of
// those left go away. Ranking only live ones keeps a new connection from
// giving way to a dead one, and both ends then rank the same ones.
func (n *Network) probePeer(newest *Conn) {
	n.capPeer(newest.peer.Key)
	n.mu.Lock()
	var older []*Conn
	for c := range n.conns {
		if c != newest && c.peer.Key == newest.peer.Key && c.order < newest.order {
			older = append(older, c)
		}
	}
	n.mu.Unlock()
	if len(older) == 0 {
		n.retire(newest)
		return
	}
	go func() {
		var wg sync.WaitGroup
		var failed atomic.Bool
		for _, c := range older {
			wg.Go(func() {
				if c.sess.Probe(context.Background(), probeTimeout) != nil {
					failed.Store(true)
				}
			})
		}
		wg.Wait()
		if failed.Load() {
			n.wakePeers()
			select {
			case n.relays.wake <- struct{}{}:
			default:
			}
		}
		n.retire(newest)
	}()
}
