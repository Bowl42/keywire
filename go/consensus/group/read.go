package group

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/openvandra/keywire/go/consensus"
)

// read is a linearizable read waiting for its index to be applied.
type read struct {
	key      string
	index    uint64
	got      bool
	done     chan struct{}
	entry    []byte
	err      error
	deadline time.Duration
	// term is the term the read was asked in: raft drops a read whose
	// leader lost its term, so it is answered then rather than at its
	// deadline.
	term uint64
	// epoch is the epoch it was asked in; an answer in another is none.
	epoch consensus.Epoch
}

func newIncarnation() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// readWait is how long a read waits for its index: a forwarded request
// lost on the way is never answered.
const readWait = 5 * time.Second

func (r *read) finish(e []byte, err error) {
	select {
	case <-r.done:
	default:
		r.entry, r.err = e, err
		close(r.done)
	}
}

// QueryLinear reads key at a point a majority confirmed, never from a
// lease: a leader that slept cannot answer from a state others moved
// past. It waits until this Node has applied up to that point.
// The caller owns the returned bytes.
func (n *Node) QueryLinear(ctx context.Context, key string) ([]byte, error) {
	r, err := n.startRead(key)
	if err != nil {
		return nil, err
	}
	select {
	case <-r.done:
		return r.entry, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (n *Node) startRead(key string) (*read, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := n.writable(); err != nil {
		return nil, err
	}
	if n.waiting() >= maxPending {
		return nil, fmt.Errorf("%w: too many reads waiting", ErrUnavailable)
	}
	n.readSeq++
	c := fmt.Sprintf("r/%s/%d", n.incarnation, n.readSeq)
	s := n.cons.Status()
	r := &read{key: key, done: make(chan struct{}), deadline: n.cfg.Clock.Now() + readWait, term: s.Term, epoch: s.Epoch}
	// Registered first: a single voter answers inside ReadIndex.
	n.reads[c] = r
	if err := n.cons.ReadIndex([]byte(c)); err != nil {
		delete(n.reads, c)
		return nil, unavailable(err)
	}
	n.serveReads()
	return r, nil
}

// readIndex is the plugin's answer to a read-index request.
func (n *Node) readIndex(ctx string, index uint64) {
	if n.stamped(ctx, index) {
		return
	}
	if r, ok := n.reads[ctx]; ok && r.epoch != n.cons.Status().Epoch {
		r.finish(nil, ErrExpired)
		delete(n.reads, ctx)
	} else if ok {
		r.index, r.got = index, true
	}
	n.serveReads()
}

// serveReads answers every read whose index this Node has applied.
func (n *Node) serveReads() {
	if n.m == nil {
		return
	}
	for c, r := range n.reads {
		if r.got && n.m.Applied() >= r.index {
			r.finish(n.m.Query(r.key))
			delete(n.reads, c)
		}
	}
}
