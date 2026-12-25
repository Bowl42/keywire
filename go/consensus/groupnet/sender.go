// Package groupnet carries the consensus group's messages between Nodes:
// a bounded queue per peer, drained in batches by one sender per peer.
package groupnet

import (
	"context"
	"sync"
	"time"

	"github.com/openvandra/keywire/go/consensus"
)

const (
	// maxMessage is one kernel message: a plugin message and its kind.
	maxMessage = consensus.MaxMessageSize + 1
	// maxBatch bounds the messages sent to a peer at once.
	maxBatch = maxMessage + 64<<10
	// maxCount bounds the messages of a batch.
	maxCount = consensus.QueuePerPeer
	// retryAfter is how long a peer whose batch failed is left alone:
	// what was queued meanwhile waits, past the bound it is dropped, and
	// raft sends again.
	retryAfter = time.Second
)

// deliver sends one batch to a peer and returns once it was taken.
type deliver func(ctx context.Context, to uint64, batch [][]byte) error

// sender queues messages per peer and never blocks the caller.
type sender struct {
	ctx     context.Context
	deliver deliver
	run     func(func())
	mu      sync.Mutex
	peers   map[uint64]*peer
}

type peer struct {
	queue   [][]byte
	sending bool
}

// newSender sends through deliver; run starts a peer's sender, which
// ends once its queue is empty or ctx ends.
func newSender(ctx context.Context, deliver deliver, run func(func())) *sender {
	return &sender{ctx: ctx, deliver: deliver, run: run, peers: map[uint64]*peer{}}
}

// Send queues msg for to; a message too large, or one past the peer's
// bound, is dropped.
func (s *sender) Send(to uint64, msg []byte) {
	if len(msg) > maxMessage || s.ctx.Err() != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.peers[to]
	if p == nil {
		p = &peer{}
		s.peers[to] = p
	}
	if len(p.queue) >= consensus.QueuePerPeer {
		return
	}
	p.queue = append(p.queue, msg)
	if !p.sending {
		p.sending = true
		s.run(func() { s.drain(to, p) })
	}
}

// drain sends p's queue in batches until it is empty.
func (s *sender) drain(to uint64, p *peer) {
	for {
		s.mu.Lock()
		batch := take(p)
		if len(batch) == 0 || s.ctx.Err() != nil {
			p.sending = false
			if len(p.queue) == 0 {
				delete(s.peers, to)
			}
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
		if s.deliver(s.ctx, to, batch) != nil {
			select {
			case <-s.ctx.Done():
			case <-time.After(retryAfter):
			}
		}
	}
}

// take removes the longest prefix of p's queue that fits a batch.
func take(p *peer) [][]byte {
	n, size := 0, 0
	for n < len(p.queue) && n < maxCount && (n == 0 || size+len(p.queue[n]) <= maxBatch) {
		size += len(p.queue[n])
		n++
	}
	batch := p.queue[:n:n]
	p.queue = p.queue[n:]
	return batch
}

// check validates a batch a peer sent.
func check(batch [][]byte) bool {
	if len(batch) == 0 || len(batch) > maxCount {
		return false
	}
	size := 0
	for _, m := range batch {
		if len(m) == 0 || len(m) > maxMessage {
			return false
		}
		size += len(m)
	}
	return size <= maxBatch
}
