package state

import (
	"math"
	"sync"
)

// liveStore holds the live collections: in memory, bounded by LiveRows and
// LiveBytes, with an epoch of its own, new at every Open. Its writes are
// staged while an update runs and published once the persistent half
// committed; publishing cannot fail (spec/state.md, 2.8).
type liveStore struct {
	mu sync.RWMutex
	s  *memState
}

func newLiveStore(l Limits) (*liveStore, error) {
	return &liveStore{s: newMemState(MemLimits{Rows: l.LiveRows, Bytes: l.LiveBytes, Collections: math.MaxInt32}, randomEpoch())}, nil
}

// begin stages a set of writes; the caller holds the State's update lock.
func (l *liveStore) begin() *memTx { return l.s.begin(&l.mu) }

// publish applies staged writes.
func (l *liveStore) publish(t *memTx) {
	l.mu.Lock()
	l.s.apply(t)
	l.mu.Unlock()
}

func (l *liveStore) read(collection string, after uint64, limit, maxBytes int) Page {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.s.read(collection, after, limit, maxBytes)
}

func (l *liveStore) get(collection, id string) (Row, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if c := l.s.colls[collection]; c != nil {
		if r := c.rows[id]; r != nil {
			return *r, true
		}
	}
	return Row{}, false
}
