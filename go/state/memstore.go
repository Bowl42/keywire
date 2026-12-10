package state

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"sort"
	"sync"
)

// MemLimits bound a MemStore: rows held (tombstones included) across all
// collections, their ids' and data's bytes, and collections.
type MemLimits struct {
	Rows, Bytes, Collections int
}

// DefaultMemLimits are the limits a zero field takes.
func DefaultMemLimits() MemLimits {
	return MemLimits{Rows: 1000000, Bytes: gib, Collections: 65536}
}

func (l MemLimits) withDefaults() (MemLimits, error) {
	d := DefaultMemLimits()
	for _, f := range []struct{ v, d *int }{{&l.Rows, &d.Rows}, {&l.Bytes, &d.Bytes}, {&l.Collections, &d.Collections}} {
		if *f.v < 0 {
			return MemLimits{}, errors.New("keywire: state MemLimits must not be negative")
		}
		if *f.v == 0 {
			*f.v = *f.d
		}
	}
	return l, nil
}

// MemStore is a Store in memory, bounded by its limits.
type MemStore struct {
	write sync.Mutex // serializes Update
	mu    sync.RWMutex
	s     *memState
}

// NewMemStore is an empty MemStore; a write past one of l fails ErrFull.
func NewMemStore(l MemLimits) (*MemStore, error) {
	l, err := l.withDefaults()
	if err != nil {
		return nil, err
	}
	return &MemStore{s: newMemState(l, randomEpoch())}, nil
}

func randomEpoch() [16]byte {
	var e [16]byte
	_, _ = rand.Read(e[:])
	return e
}

// Open returns the store's epoch.
func (m *MemStore) Open(context.Context) ([16]byte, error) { return m.s.epoch, nil }

// Update runs fn in one transaction.
func (m *MemStore) Update(ctx context.Context, fn func(StoreTx) error) error {
	m.write.Lock()
	defer m.write.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	t := m.s.begin(&m.mu)
	if err := fn(t); err != nil {
		return err
	}
	m.mu.Lock()
	m.s.apply(t)
	m.mu.Unlock()
	return nil
}

// ReadRows reads rows of collection from one committed snapshot.
func (m *MemStore) ReadRows(_ context.Context, collection string, after uint64, limit, maxBytes int) (Page, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.s.read(collection, after, limit, maxBytes), nil
}

// Outcome reads key's committed outcome.
func (m *MemStore) Outcome(_ context.Context, key CommandKey) (Outcome, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	o, ok := m.s.outcomes[key]
	return o, ok, nil
}

// OutcomeResult reads key's committed outcome and its result.
func (m *MemStore) OutcomeResult(_ context.Context, key CommandKey) (Outcome, []byte, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	o, ok := m.s.outcomes[key]
	return o, m.s.results[key], ok, nil
}

var (
	_ ResultStore   = (*MemStore)(nil)
	_ ResultStoreTx = (*memTx)(nil)
)

// Close does nothing.
func (m *MemStore) Close() error { return nil }

// memState is a store's content in memory: what MemStore and the live
// store hold.
type memState struct {
	limits MemLimits
	epoch  [16]byte
	head   uint64
	// dropFloor is the version the latest Drop consumed: the floor of a
	// collection not held, and the first floor of one created.
	dropFloor uint64
	rows      int
	bytes     int
	colls     map[string]*memColl
	outcomes  map[CommandKey]Outcome
	// results are the outcomes' results, of those that have one;
	// resultBytes their bytes.
	results     map[CommandKey][]byte
	resultBytes int
	// byAge lists outcome keys ascending by At; keys dropped since are
	// skipped. front is where the live part starts.
	byAge []ageKey
	front int
	meta  *OutcomeMeta
	// feeds are the feeds held, each counted as a collection.
	feeds map[string]*memFeed
}

type ageKey struct {
	at  uint64
	key CommandKey
}

type memColl struct {
	rows map[string]*Row
	// order lists (version, id) ascending; entries whose row has since
	// changed are stale and skipped.
	order      []memVersion
	stale      int
	tombstones int
	floor      uint64
}

type memVersion struct {
	version uint64
	id      string
}

func newMemState(l MemLimits, epoch [16]byte) *memState {
	return &memState{limits: l, epoch: epoch, colls: map[string]*memColl{}, outcomes: map[CommandKey]Outcome{}, results: map[CommandKey][]byte{}, feeds: map[string]*memFeed{}}
}

func rowSize(id string, data []byte) int { return len(id) + len(data) }

func (s *memState) read(collection string, after uint64, limit, maxBytes int) Page {
	page := Page{Epoch: s.epoch, Head: s.head, Floor: s.dropFloor}
	c := s.colls[collection]
	if c == nil {
		return page
	}
	page.Floor = c.floor
	size := 0
	i := sort.Search(len(c.order), func(i int) bool { return c.order[i].version > after })
	for ; i < len(c.order); i++ {
		v := c.order[i]
		r := c.rows[v.id]
		if r == nil || r.Version != v.version {
			continue
		}
		n := rowSize(r.ID, r.Data)
		if len(page.Rows) == limit || len(page.Rows) > 0 && size+n > maxBytes {
			page.More = true
			break
		}
		page.Rows = append(page.Rows, *r)
		size += n
	}
	return page
}

// oldestTombstone is the id of c's tombstone of the lowest version, among
// those skip does not hide.
func (c *memColl) oldestTombstone(skip func(id string) bool) (string, bool) {
	if c == nil || c.tombstones == 0 {
		return "", false
	}
	for _, v := range c.order {
		r := c.rows[v.id]
		if r == nil || r.Version != v.version || !r.Deleted || skip(v.id) {
			continue
		}
		return v.id, true
	}
	return "", false
}

// compact drops stale order entries once they outnumber live ones.
func (c *memColl) compact() {
	if c.stale <= len(c.order)/2 {
		return
	}
	live := c.order[:0]
	for _, v := range c.order {
		if r := c.rows[v.id]; r != nil && r.Version == v.version {
			live = append(live, v)
		}
	}
	clear(c.order[len(live):])
	c.order = live
	c.stale = 0
}

// memTx is a transaction over a memState: writes staged apart from it,
// applied only by apply, which cannot fail.
type memTx struct {
	s         *memState
	mu        *sync.RWMutex // guards s against apply while reading
	head      uint64
	dropFloor uint64
	rows      int
	size      int
	// colls are the collections the transaction changed.
	colls    map[string]*txColl
	outcomes map[CommandKey]Outcome
	// results holds the result of each outcome in outcomes that has one.
	results     map[CommandKey][]byte
	resultBytes int
	dropped     map[CommandKey]bool
	dropAll     bool
	nOut        int
	meta        *OutcomeMeta
	// feeds are the feeds the transaction touched; nFeeds counts those
	// held as of it.
	feeds  map[string]*txFeed
	nFeeds int
}

type txColl struct {
	// discarded: the committed rows are gone; removed: so is the
	// collection, until written again.
	discarded bool
	removed   bool
	// rows are the rows written; nil marks one purged.
	rows       map[string]*Row
	order      []memVersion
	tombstones int
	floor      uint64
}

func (s *memState) begin(mu *sync.RWMutex) *memTx {
	return &memTx{s: s, mu: mu, head: s.head, dropFloor: s.dropFloor, rows: s.rows, size: s.bytes, colls: map[string]*txColl{}, nOut: len(s.outcomes), resultBytes: s.resultBytes, nFeeds: len(s.feeds)}
}

func (t *memTx) rlock() func() {
	if t.mu == nil {
		return func() {}
	}
	t.mu.RLock()
	return t.mu.RUnlock
}

// base is collection's committed rows, unless the transaction discarded
// them.
func (t *memTx) base(collection string) *memColl {
	if tc := t.colls[collection]; tc != nil && tc.discarded {
		return nil
	}
	return t.s.colls[collection]
}

// coll is collection as the transaction changes it, holding it if new
// (or removed by Drop) within the Collections limit. A collection created
// starts with the drop floor.
func (t *memTx) coll(collection string) (*txColl, error) {
	tc := t.colls[collection]
	if tc != nil && !tc.removed {
		return tc, nil
	}
	base := t.s.colls[collection]
	if (tc != nil || base == nil) && t.collCount() >= t.s.limits.Collections {
		return nil, ErrFull
	}
	if tc != nil {
		tc.removed, tc.floor = false, t.dropFloor
		return tc, nil
	}
	tc = &txColl{rows: map[string]*Row{}, floor: t.dropFloor}
	if base != nil {
		tc.tombstones, tc.floor = base.tombstones, base.floor
	}
	t.colls[collection] = tc
	return tc, nil
}

// collCount is how many collections are held as of the transaction.
func (t *memTx) collCount() int {
	n := len(t.s.colls) + t.nFeeds
	for name, tc := range t.colls {
		switch held := t.s.colls[name] != nil; {
		case !held && !tc.removed:
			n++
		case held && tc.removed:
			n--
		}
	}
	return n
}

func (t *memTx) get(collection, id string) (*Row, bool) {
	if tc := t.colls[collection]; tc != nil {
		if r, ok := tc.rows[id]; ok {
			return r, r != nil
		}
	}
	defer t.rlock()()
	if c := t.base(collection); c != nil {
		if r := c.rows[id]; r != nil {
			return r, true
		}
	}
	return nil, false
}

func (t *memTx) Get(collection, id string) (Row, bool, error) {
	r, ok := t.get(collection, id)
	if !ok {
		return Row{}, false, nil
	}
	return *r, true, nil
}

func (t *memTx) Put(collection string, r Row) (uint64, error) {
	old, had := t.get(collection, r.ID)
	if r.Deleted {
		r.Data = nil
	}
	rows, size := t.rows, t.size+rowSize(r.ID, r.Data)
	if had {
		size -= rowSize(old.ID, old.Data)
	} else {
		rows++
	}
	if rows > t.s.limits.Rows || size > t.s.limits.Bytes || t.head == maxVersion {
		return 0, ErrFull
	}
	tc, err := t.coll(collection)
	if err != nil {
		return 0, err
	}
	t.rows, t.size = rows, size
	t.head++
	r.Version = t.head
	if had && old.Deleted {
		tc.tombstones--
	}
	if r.Deleted {
		tc.tombstones++
	}
	tc.rows[r.ID] = &r
	tc.order = append(tc.order, memVersion{r.Version, r.ID})
	return r.Version, nil
}

// maxVersion is the highest version a store assigns.
const maxVersion = 1<<63 - 1

func (t *memTx) Purge(collection, id string) error {
	r, ok := t.get(collection, id)
	if !ok || !r.Deleted {
		return nil
	}
	tc, err := t.coll(collection)
	if err != nil {
		return err
	}
	tc.rows[id] = nil
	tc.tombstones--
	tc.floor = max(tc.floor, r.Version)
	t.rows--
	t.size -= rowSize(r.ID, r.Data)
	return nil
}

func (t *memTx) Discard(collection string) error {
	if t.head == maxVersion {
		return ErrFull
	}
	tc, err := t.coll(collection)
	if err != nil {
		return err
	}
	t.uncount(collection, tc)
	t.head++
	*tc = txColl{discarded: true, rows: map[string]*Row{}, floor: t.head}
	return nil
}

// uncount takes every row of collection out of the transaction's counts:
// the committed ones and those written here (tc, if not nil).
func (t *memTx) uncount(collection string, tc *txColl) {
	unlock := t.rlock()
	if c := t.base(collection); c != nil {
		for id, r := range c.rows {
			if tc != nil {
				if _, written := tc.rows[id]; written {
					continue
				}
			}
			t.rows--
			t.size -= rowSize(id, r.Data)
		}
	}
	unlock()
	if tc == nil {
		return
	}
	for _, r := range tc.rows {
		if r != nil {
			t.rows--
			t.size -= rowSize(r.ID, r.Data)
		}
	}
}

// Drop removes collection whole, writing no tombstones: head and the drop
// floor become the old head plus one. A collection not held is left as it
// is, consuming no version.
func (t *memTx) Drop(collection string) error {
	tc := t.colls[collection]
	if tc != nil && tc.removed || tc == nil && t.s.colls[collection] == nil {
		return nil
	}
	if t.head == maxVersion {
		return ErrFull
	}
	t.uncount(collection, tc)
	t.head++
	t.dropFloor = t.head
	t.colls[collection] = &txColl{discarded: true, removed: true, rows: map[string]*Row{}, floor: t.head}
	return nil
}

func (t *memTx) Tombstones(collection string) (int, error) {
	if tc := t.colls[collection]; tc != nil {
		return tc.tombstones, nil
	}
	defer t.rlock()()
	if c := t.s.colls[collection]; c != nil {
		return c.tombstones, nil
	}
	return 0, nil
}

func (t *memTx) OldestTombstone(collection string) (string, bool, error) {
	tc := t.colls[collection]
	unlock := t.rlock()
	id, ok := t.base(collection).oldestTombstone(func(id string) bool {
		if tc == nil {
			return false
		}
		_, written := tc.rows[id]
		return written
	})
	unlock()
	if ok {
		return id, true, nil
	}
	if tc != nil {
		for _, v := range tc.order {
			if r := tc.rows[v.id]; r != nil && r.Version == v.version && r.Deleted {
				return v.id, true, nil
			}
		}
	}
	return "", false, nil
}

func (t *memTx) Outcome(key CommandKey) (Outcome, bool, error) {
	if o, ok := t.outcomes[key]; ok {
		return o, true, nil
	}
	if t.dropAll || t.dropped[key] {
		return Outcome{}, false, nil
	}
	defer t.rlock()()
	o, ok := t.s.outcomes[key]
	return o, ok, nil
}

// result is the result of key's outcome as of the transaction, if any.
func (t *memTx) result(key CommandKey) []byte {
	if _, ok := t.outcomes[key]; ok {
		return t.results[key]
	}
	if t.dropAll || t.dropped[key] {
		return nil
	}
	defer t.rlock()()
	return t.s.results[key]
}

func (t *memTx) OutcomeResult(key CommandKey) (Outcome, []byte, bool, error) {
	o, ok, err := t.Outcome(key)
	if !ok || err != nil {
		return Outcome{}, nil, false, err
	}
	return o, t.result(key), true, nil
}

func (t *memTx) PutOutcome(key CommandKey, o Outcome) error { return t.PutOutcomeResult(key, o, nil) }

func (t *memTx) PutOutcomeResult(key CommandKey, o Outcome, result []byte) error {
	if _, ok, _ := t.Outcome(key); ok {
		t.resultBytes -= len(t.result(key))
	} else {
		t.nOut++
	}
	if t.outcomes == nil {
		t.outcomes = map[CommandKey]Outcome{}
	}
	t.outcomes[key] = o
	// results is made only once one is set: most outcomes have none.
	if len(result) > 0 {
		if t.results == nil {
			t.results = map[CommandKey][]byte{}
		}
		t.results[key] = result
	} else {
		delete(t.results, key)
	}
	t.resultBytes += len(result)
	return nil
}

func (t *memTx) Outcomes() (int, error) { return t.nOut, nil }

func (t *memTx) OutcomeResultBytes() (int, error) { return t.resultBytes, nil }

func (t *memTx) DropOutcomes(before uint64, most int) (int, error) {
	n, _, err := t.DropOutcomeResults(before, most)
	return n, err
}

func (t *memTx) DropOutcomeResults(before uint64, most int) (int, int, error) {
	n, size := 0, 0
	if !t.dropAll {
		unlock := t.rlock()
		for _, a := range t.s.byAge[t.s.front:] {
			if n == most || a.at >= before {
				break
			}
			o, ok := t.s.outcomes[a.key]
			if !ok || o.At != a.at || t.dropped[a.key] {
				continue
			}
			if _, rewritten := t.outcomes[a.key]; rewritten {
				continue
			}
			if t.dropped == nil {
				t.dropped = map[CommandKey]bool{}
			}
			t.dropped[a.key] = true
			size += len(t.s.results[a.key])
			n++
		}
		unlock()
	}
	// Outcomes written in this transaction, oldest first.
	if n < most {
		var mine []ageKey
		for k, o := range t.outcomes {
			if o.At < before {
				mine = append(mine, ageKey{o.At, k})
			}
		}
		sort.Slice(mine, func(i, j int) bool { return mine[i].at < mine[j].at })
		for _, a := range mine[:min(len(mine), most-n)] {
			size += len(t.results[a.key])
			delete(t.outcomes, a.key)
			delete(t.results, a.key)
			if t.dropped == nil {
				t.dropped = map[CommandKey]bool{}
			}
			t.dropped[a.key] = true
			n++
		}
	}
	t.nOut -= n
	t.resultBytes -= size
	return n, size, nil
}

func (t *memTx) DropAllOutcomes() error {
	t.dropAll, t.outcomes, t.results, t.dropped, t.nOut, t.resultBytes = true, nil, nil, nil, 0, 0
	return nil
}

func (t *memTx) OutcomeMeta() (OutcomeMeta, bool, error) {
	if t.meta != nil {
		return *t.meta, true, nil
	}
	defer t.rlock()()
	if t.s.meta != nil {
		return *t.s.meta, true, nil
	}
	return OutcomeMeta{}, false, nil
}

func (t *memTx) SetOutcomeMeta(m OutcomeMeta) error {
	t.meta = &m
	return nil
}

// apply commits t to s; it cannot fail. The caller holds s's write lock.
func (s *memState) apply(t *memTx) {
	s.dropFloor = t.dropFloor
	for name, tc := range t.colls {
		if tc.removed {
			delete(s.colls, name)
			continue
		}
		c := s.colls[name]
		if tc.discarded || c == nil {
			c = &memColl{rows: map[string]*Row{}}
			s.colls[name] = c
		}
		for id, r := range tc.rows {
			if old := c.rows[id]; old != nil {
				c.stale++
			}
			if r == nil {
				delete(c.rows, id)
				continue
			}
			c.rows[id] = r
		}
		for _, v := range tc.order {
			if r := tc.rows[v.id]; r != nil && r.Version == v.version {
				c.order = append(c.order, v)
			}
		}
		c.tombstones, c.floor = tc.tombstones, tc.floor
		c.compact()
		// Holding nothing, at a floor not past the drop floor, it reads
		// as a collection not held.
		if len(c.rows) == 0 && c.floor <= s.dropFloor {
			delete(s.colls, name)
		}
	}
	s.head, s.rows, s.bytes = t.head, t.rows, t.size
	s.applyFeeds(t)
	if t.dropAll {
		s.outcomes, s.results, s.byAge, s.front = map[CommandKey]Outcome{}, map[CommandKey][]byte{}, nil, 0
	}
	for k := range t.dropped {
		delete(s.outcomes, k)
		delete(s.results, k)
	}
	s.resultBytes = t.resultBytes
	if len(t.outcomes) > 0 {
		added := make([]ageKey, 0, len(t.outcomes))
		for k, o := range t.outcomes {
			s.outcomes[k] = o
			if r := t.results[k]; len(r) > 0 {
				s.results[k] = r
			} else {
				delete(s.results, k)
			}
			added = append(added, ageKey{o.At, k})
		}
		sort.Slice(added, func(i, j int) bool { return added[i].at < added[j].at })
		for _, a := range added {
			s.insertAge(a)
		}
	}
	s.trimAge()
	if t.meta != nil {
		m := *t.meta
		s.meta = &m
	}
}

// insertAge keeps byAge ascending by At: an outcome is nearly always the
// latest, so it is appended.
func (s *memState) insertAge(a ageKey) {
	live := s.byAge[s.front:]
	if len(live) == 0 || live[len(live)-1].at <= a.at {
		s.byAge = append(s.byAge, a)
		return
	}
	i := s.front + sort.Search(len(live), func(i int) bool { return live[i].at > a.at })
	s.byAge = append(s.byAge, ageKey{})
	copy(s.byAge[i+1:], s.byAge[i:])
	s.byAge[i] = a
}

// trimAge drops the keys of outcomes since dropped from byAge's front, and
// compacts it once half of it is dead.
func (s *memState) trimAge() {
	for s.front < len(s.byAge) {
		a := s.byAge[s.front]
		if o, ok := s.outcomes[a.key]; ok && o.At == a.at {
			break
		}
		s.byAge[s.front] = ageKey{}
		s.front++
	}
	if len(s.byAge)-s.front > 2*len(s.outcomes)+64 || s.front > 64 && s.front > len(s.byAge)/2 {
		live := make([]ageKey, 0, len(s.outcomes))
		for _, a := range s.byAge[s.front:] {
			if o, ok := s.outcomes[a.key]; ok && o.At == a.at {
				live = append(live, a)
			}
		}
		s.byAge, s.front = live, 0
	}
}

// cloneData is a copy of data a caller may change.
func cloneData(data []byte) []byte {
	if data == nil {
		return nil
	}
	return bytes.Clone(data)
}
