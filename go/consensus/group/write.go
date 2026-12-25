package group

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/openvandra/keywire/go/consensus"
)

// ErrExpired answers a write or read whose outcome did not arrive in
// time: its proposal may have been lost with a leader. A write may be
// sent again under the same op.
var ErrExpired = fmt.Errorf("%w: no answer in time; retry under the same op", ErrUnavailable)

// Pending is a write waiting for its entry to apply.
type Pending struct {
	key      string
	digest   string
	done     chan struct{}
	res      Result
	err      error
	deadline time.Duration
}

// Done is closed once the write is answered.
func (p *Pending) Done() <-chan struct{} { return p.done }

// Result returns a caller-owned copy of the response, or why there is no answer.
func (p *Pending) Result() ([]byte, error) {
	if p.err != nil {
		return nil, p.err
	}
	return slices.Clone(p.res.Data), p.res.Err
}

func (p *Pending) finish(res Result, err error) {
	select {
	case <-p.done:
	default:
		p.res, p.err = res, err
		close(p.done)
	}
}

// Submit proposes p and returns its waiter. Every waiter of an op is
// answered when an entry of that op applies, from the ledger: its result
// for the same command, op_conflict for another, even one whose own
// proposal was lost.
//
// Callers must bound the size of p. Submit runs Machine.Prepare under the
// group lock even for proposals larger than consensus.MaxEntrySize so it
// can answer retries from the ledger.
func (n *Node) Submit(p []byte) (*Pending, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := n.writable(); err != nil {
		return nil, err
	}
	op, previous, err := n.m.Prepare(p)
	if err != nil {
		return nil, err
	}
	w := &Pending{key: op.Key, digest: op.Digest, done: make(chan struct{}), deadline: n.cfg.Clock.Now() + writeWait}
	if previous != nil {
		w.finish(*previous, nil)
		return w, nil
	}
	if len(p) > consensus.MaxEntrySize {
		return nil, ErrFull
	}
	if n.waiting() >= maxPending {
		return nil, fmt.Errorf("%w: too many writes waiting", ErrUnavailable)
	}
	// Registered first: a single voter applies inside Propose.
	n.pending[w.key] = append(n.pending[w.key], w)
	if _, err := n.cons.Propose(p); err != nil {
		n.dropWaiter(w)
		return nil, unavailable(err)
	}
	return w, nil
}

// writable refuses a write this Node cannot propose now.
func (n *Node) writable() error {
	if n.failed != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, ErrStopped)
	}
	if n.m == nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, ErrNotMember)
	}
	return nil
}

func unavailable(err error) error {
	if errors.Is(err, consensus.ErrStopped) {
		err = consensus.ErrNoQuorum
	}
	return fmt.Errorf("%w: %w", ErrUnavailable, err)
}

func (n *Node) waiting() int {
	c := len(n.reads)
	for _, ws := range n.pending {
		c += len(ws)
	}
	return c
}

func (n *Node) dropWaiter(w *Pending) {
	ws := n.pending[w.key]
	for i, x := range ws {
		if x == w {
			ws = append(ws[:i], ws[i+1:]...)
			break
		}
	}
	if len(ws) == 0 {
		delete(n.pending, w.key)
	} else {
		n.pending[w.key] = ws
	}
}

// answer answers every waiter of a's op.
func (n *Node) answer(a applied) {
	for _, w := range n.pending[a.key] {
		w.finish(answer(a.res, a.dig, w.digest), nil)
	}
	delete(n.pending, a.key)
}

// answer is what a waiter for payload digest gets once the ledger holds
// its op with res for the command digest won.
func answer(res Result, won, digest string) Result {
	if won != digest {
		return Result{Err: ErrOpConflict}
	}
	return res
}

// Write submits p and waits for its answer. As with Submit, callers must
// bound the size of p.
func (n *Node) Write(ctx context.Context, p []byte) ([]byte, error) {
	w, err := n.Submit(p)
	if err != nil {
		return nil, err
	}
	select {
	case <-w.done:
		return w.Result()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Query reads locally applied state. It returns nil before a machine is installed.
// The caller owns the returned bytes.
func (n *Node) Query(key string) ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.m == nil {
		return nil, nil
	}
	return n.m.Query(key)
}

// expire answers writes and reads past their deadline, so lost proposals
// never hold a slot.
func (n *Node) expire() {
	now := n.cfg.Clock.Now()
	for k, ws := range n.pending {
		ws = slices.DeleteFunc(ws, func(w *Pending) bool {
			if now > w.deadline {
				w.finish(Result{}, ErrExpired)
				return true
			}
			return false
		})
		if len(ws) == 0 {
			delete(n.pending, k)
		} else {
			n.pending[k] = ws
		}
	}
	term := n.cons.Status().Term
	for c, r := range n.reads {
		if now > r.deadline || (!r.got && r.term != term) {
			r.finish(nil, ErrExpired)
			delete(n.reads, c)
		}
	}
}
