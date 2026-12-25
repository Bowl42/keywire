package drill

import (
	"errors"
	"fmt"
	"time"

	"github.com/openvandra/keywire/go/consensus"
)

// Stamp is proof that a majority confirmed a leader at Index in Epoch.
// Its age only grows: it starts at the read-index round and every hand-on
// adds the whole round trip.
type Stamp struct {
	Epoch consensus.Epoch
	Index uint64
	age   time.Duration
	at    time.Duration
}

// Age on the sleep-counting clock.
func (s Stamp) Age(now time.Duration) time.Duration { return s.age + now - s.at }

type round struct {
	ctx   string
	start time.Duration
	index uint64
	got   bool
}

// Read is a linearizable read waiting for its index to be applied.
type Read struct {
	Key   string
	ctx   string
	index uint64
	got   bool
	Done  bool
	Value string
	Found bool
	// Err is set, with Done, when the read was refused or expired.
	Err      error
	deadline time.Duration
}

// refreshStamp starts a read-index round on a ready leader, and on every
// other Node takes the youngest stamp a reachable peer holds.
func (n *Node) refreshStamp() {
	if n.Ready() {
		// Set first: a single voter answers inside ReadIndex.
		n.round = &round{ctx: fmt.Sprintf("stamp/%d", n.ticks), start: n.net.Now()}
		if n.cons.ReadIndex([]byte(n.round.ctx)) != nil {
			n.round = nil
		}
		return
	}
	for _, p := range n.net.Reachable(n.ID) {
		n.offer(p.stamp)
	}
}

// offer takes a peer's stamp if it is of this epoch and younger than the
// one held. The simulated round trip is instantaneous.
func (n *Node) offer(s *Stamp) {
	if s == nil || s.Epoch != n.doc.Epoch || n.isJoining() {
		return
	}
	now := n.net.Now()
	if n.stamp != nil && n.stamp.Age(now) <= s.Age(now) {
		return
	}
	c := Stamp{Epoch: s.Epoch, Index: s.Index, age: s.Age(now), at: now}
	n.stamp = &c
}

// ReadIndex is the plugin's answer to a read-index request.
func (n *Node) ReadIndex(ctx []byte, index uint64) {
	c := string(ctx)
	if n.round != nil && n.round.ctx == c {
		n.round.index, n.round.got = index, true
	}
	if r, ok := n.reads[c]; ok {
		r.index, r.got = index, true
	}
	n.serveReads()
}

func (n *Node) serveReads() {
	if r := n.round; r != nil && r.got && n.doc.Applied >= r.index {
		n.stamp = &Stamp{Epoch: n.doc.Epoch, Index: r.index, at: r.start}
		n.round = nil
	}
	for c, r := range n.reads {
		if r.got && n.doc.Applied >= r.index {
			it, ok := n.doc.Items[r.Key]
			r.Done, r.Value, r.Found = true, it.Value, ok
			delete(n.reads, c)
		}
	}
}

// ReadLinear starts a linearizable read of key. It is answered with the
// value, or with an error if the Node drops it or no index arrives in
// time. A Node joining an epoch refuses: the new epoch's read index says
// nothing about the old document it still holds.
func (n *Node) ReadLinear(key string) (*Read, error) {
	if n.isJoining() {
		return nil, ErrJoining
	}
	if len(n.reads) >= maxReads {
		return nil, errors.New("drill: too many reads in flight")
	}
	n.readSeq++
	r := &Read{Key: key, ctx: fmt.Sprintf("read/%d", n.readSeq), deadline: n.net.Now() + waitFor}
	// Registered first: a single voter answers inside ReadIndex.
	n.reads[r.ctx] = r
	if err := n.cons.ReadIndex([]byte(r.ctx)); err != nil {
		delete(n.reads, r.ctx)
		return nil, err
	}
	n.serveReads()
	return r, nil
}

// Fresh reports whether this Node may widen from the document: a single
// Node is its own group; any other needs a stamp younger than an hour
// whose index it has applied, and no hash divergence. A Node joining an
// epoch is never fresh: its document is the one the epoch replaces.
func (n *Node) Fresh() bool {
	if n.Diverged || n.isJoining() {
		return false
	}
	if len(n.cons.Members()) == 1 {
		return true
	}
	s := n.stamp
	return s != nil && s.Epoch == n.doc.Epoch && s.Age(n.net.Now()) < maxStampAge && n.doc.Applied >= s.Index
}

// Allowed reports whether perm is granted on target's generation and
// may be used here now.
func (n *Node) Allowed(target string, gen uint64, perm string) bool {
	k := grantKey(target, perm)
	g, ok := n.doc.Grants[k]
	if !ok || g.Gen != gen || n.doc.Recovering || n.doc.Suspended[k] || !n.Fresh() {
		return false
	}
	return !n.Restricted(target, gen, perm, g.After)
}

// Restricted reports whether any record this Node holds, committed or
// only in its own store, narrows perm beyond what after supersedes.
func (n *Node) Restricted(target string, gen uint64, perm string, after map[string]uint64) bool {
	for _, set := range []map[string]Restriction{n.store, n.doc.Records} {
		for k, r := range set {
			if r.Restricts(target, gen, perm) && r.Hi > after[k] {
				return true
			}
		}
	}
	return false
}
