// Package stateshared holds the rules of State's shared collections:
// entries, the order in which writes win, the write clock, hashes and
// buckets, how entries merge, and the index a device keeps of each
// collection. spec/state.md, sections 2.6 and 5.3, specifies them.
package stateshared

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"time"
	"unicode"
	"unicode/utf8"
)

// Buckets is how many buckets ids fall into.
const Buckets = 16

// MaxInteger bounds time_ms, as integers elsewhere in keywire.
const MaxInteger = 1<<53 - 1

const (
	// BatchEntries bounds the entries of one SyncBatch.
	BatchEntries = 60
	// BatchFill is how many bytes a batch of more than one entry fills up
	// to.
	BatchFill = 64 << 10
)

// Entry is one write of one id.
type Entry struct {
	ID      string
	Value   []byte
	Deleted bool
	TimeMs  uint64
	Counter uint32
	Writer  [32]byte
}

// Limits bound what a device holds and takes of one collection.
type Limits struct {
	MaxID      int
	MaxValue   int
	MaxEntries int
	MaxBytes   int
	Retention  time.Duration
	MaxSkew    time.Duration
}

// ValidName reports whether name is 1 to max bytes of UTF-8 with no
// control character.
func ValidName(name string, max int) bool {
	if name == "" || len(name) > max || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if unicode.Is(unicode.Cc, r) {
			return false
		}
	}
	return true
}

// Valid reports whether e is an entry l takes, as to its shape.
func (e Entry) Valid(l Limits) bool {
	return ValidName(e.ID, l.MaxID) && len(e.Value) <= l.MaxValue && (!e.Deleted || len(e.Value) == 0) &&
		e.TimeMs > 0 && e.TimeMs <= MaxInteger && e.Writer != [32]byte{}
}

// Size is what an entry counts against MaxBytes.
func (e Entry) Size() int { return len(e.ID) + len(e.Value) }

// Compare orders two writes of an id: the greater wins. It orders by time,
// counter, writer, deletion over value, and value, so that any two
// different writes are ordered.
func Compare(a, b Entry) int {
	return cmp.Or(
		cmp.Compare(a.TimeMs, b.TimeMs),
		cmp.Compare(a.Counter, b.Counter),
		bytes.Compare(a.Writer[:], b.Writer[:]),
		cmp.Compare(boolInt(a.Deleted), boolInt(b.Deleted)),
		bytes.Compare(a.Value, b.Value),
	)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Hash is an entry's SHA-256 over its canonical layout, in collection.
func Hash(collection string, e Entry) [32]byte {
	h := sha256.New()
	h.Write([]byte("keywire state entry\x00"))
	var n [8]byte
	binary.BigEndian.PutUint16(n[:2], uint16(len(collection)))
	h.Write(n[:2])
	h.Write([]byte(collection))
	binary.BigEndian.PutUint16(n[:2], uint16(len(e.ID)))
	h.Write(n[:2])
	h.Write([]byte(e.ID))
	h.Write([]byte{byte(boolInt(e.Deleted))})
	binary.BigEndian.PutUint64(n[:], e.TimeMs)
	h.Write(n[:])
	binary.BigEndian.PutUint32(n[:4], e.Counter)
	h.Write(n[:4])
	h.Write(e.Writer[:])
	binary.BigEndian.PutUint32(n[:4], uint32(len(e.Value)))
	h.Write(n[:4])
	h.Write(e.Value)
	return [32]byte(h.Sum(nil))
}

// Bucket is the bucket id falls into in collection.
func Bucket(collection, id string) int {
	h := sha256.New()
	h.Write([]byte("keywire state id\x00"))
	var n [2]byte
	binary.BigEndian.PutUint16(n[:], uint16(len(collection)))
	h.Write(n[:])
	h.Write([]byte(collection))
	h.Write([]byte(id))
	return int(h.Sum(nil)[0] >> 4)
}

// Outcome is what merging an entry would do.
type Outcome int

const (
	// Applied: the entry becomes the id's.
	Applied Outcome = iota
	// Lost: the id holds a write that wins over it, or the same.
	Lost
	// Ahead: its time is more than MaxSkew ahead of now.
	Ahead
	// Lapsed: it is a deletion older than Retention.
	Lapsed
	// Full: taking it would pass MaxEntries or MaxBytes.
	Full
	// Invalid: its shape is not one the limits take.
	Invalid
)

// Lapsed reports whether e is a deletion older than Retention at now.
func (e Entry) Lapsed(now time.Time, l Limits) bool {
	return e.Deleted && int64(e.TimeMs)+l.Retention.Milliseconds() < now.UnixMilli()
}

type held struct {
	e    Entry
	hash [32]byte
}

// Index is the entries a device holds of one collection, one per id, with
// their hashes and each bucket's digest.
type Index struct {
	collection string
	entries    map[string]*held
	size       int
	// digests caches each bucket's digest; dirty marks those to work out
	// again.
	digests [Buckets][32]byte
	dirty   [Buckets]bool
}

// NewIndex is an empty index of collection.
func NewIndex(collection string) *Index {
	x := &Index{collection: collection, entries: map[string]*held{}}
	for i := range x.dirty {
		x.dirty[i] = true
	}
	return x
}

// Collection is the index's collection.
func (x *Index) Collection() string { return x.collection }

// Len is the number of entries, deletions included.
func (x *Index) Len() int { return len(x.entries) }

// Bytes is the entries' size.
func (x *Index) Bytes() int { return x.size }

// Get returns id's entry.
func (x *Index) Get(id string) (Entry, bool) {
	h, ok := x.entries[id]
	if !ok {
		return Entry{}, false
	}
	return h.e, true
}

// Entries are the entries in order of their ids' bytes.
func (x *Index) Entries() []Entry {
	out := make([]Entry, 0, len(x.entries))
	for _, h := range x.entries {
		out = append(out, h.e)
	}
	slices.SortFunc(out, func(a, b Entry) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

// Set makes e id's entry, as it is: the caller checked it.
func (x *Index) Set(e Entry) {
	if cur, ok := x.entries[e.ID]; ok {
		x.size -= cur.e.Size()
	}
	x.entries[e.ID] = &held{e: e, hash: Hash(x.collection, e)}
	x.size += e.Size()
	x.dirty[Bucket(x.collection, e.ID)] = true
}

// Remove drops id's entry.
func (x *Index) Remove(id string) {
	if cur, ok := x.entries[id]; ok {
		x.size -= cur.e.Size()
		delete(x.entries, id)
		x.dirty[Bucket(x.collection, id)] = true
	}
}

// Lapsed are the ids of deletions older than Retention at now, in order
// of their bytes.
func (x *Index) Lapsed(now time.Time, l Limits) []string {
	var out []string
	for id, h := range x.entries {
		if h.e.Lapsed(now, l) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// Digests are each bucket's SHA-256 over the hashes of its entries, in
// order of their ids' bytes.
func (x *Index) Digests() [Buckets][32]byte {
	var ids [Buckets][]string
	any := false
	for i := range x.dirty {
		any = any || x.dirty[i]
	}
	if any {
		for id := range x.entries {
			if b := Bucket(x.collection, id); x.dirty[b] {
				ids[b] = append(ids[b], id)
			}
		}
		for b := range x.dirty {
			if !x.dirty[b] {
				continue
			}
			slices.Sort(ids[b])
			h := sha256.New()
			for _, id := range ids[b] {
				sum := x.entries[id].hash
				h.Write(sum[:])
			}
			x.digests[b] = [32]byte(h.Sum(nil))
			x.dirty[b] = false
		}
	}
	return x.digests
}

// Differing are the entries of the buckets whose digests differ from
// remote's, in order of their ids' bytes.
func (x *Index) Differing(remote [Buckets][32]byte) []Entry {
	local := x.Digests()
	var out []Entry
	for _, e := range x.Entries() {
		if b := Bucket(x.collection, e.ID); local[b] != remote[b] {
			out = append(out, e)
		}
	}
	return out
}

// Top is the greatest time_ms held and the greatest counter at it.
func (x *Index) Top() (timeMs uint64, counter uint32) {
	for _, h := range x.entries {
		if h.e.TimeMs > timeMs || h.e.TimeMs == timeMs && h.e.Counter > counter {
			timeMs, counter = h.e.TimeMs, h.e.Counter
		}
	}
	return timeMs, counter
}

// Staged is an index with writes not yet committed over it. Merging into
// it changes the index only once Commit is called.
type Staged struct {
	x     *Index
	over  map[string]Entry
	order []string
	size  int
	count int
}

// Stage starts a set of writes over x.
func (x *Index) Stage() *Staged {
	return &Staged{x: x, size: x.size, count: len(x.entries)}
}

// Get returns id's entry, the staged one if any.
func (s *Staged) Get(id string) (Entry, bool) {
	if e, ok := s.over[id]; ok {
		return e, true
	}
	return s.x.Get(id)
}

// Changed are the staged entries, in the order they were first staged.
func (s *Staged) Changed() []Entry {
	out := make([]Entry, len(s.order))
	for i, id := range s.order {
		out[i] = s.over[id]
	}
	return out
}

// Next is the clock of a new write at now: later than every entry held,
// staged ones included.
func (s *Staged) Next(now time.Time) (timeMs uint64, counter uint32) {
	topT, topC := s.x.Top()
	for _, e := range s.over {
		if e.TimeMs > topT || e.TimeMs == topT && e.Counter > topC {
			topT, topC = e.TimeMs, e.Counter
		}
	}
	timeMs = uint64(max(1, now.UnixMilli()))
	switch {
	case topT < timeMs:
		return timeMs, 0
	case topC == ^uint32(0):
		return topT + 1, 0
	}
	return topT, topC + 1
}

// Merge stages e if it wins over what id holds and fits l. skew applies
// MaxSkew, as for entries a peer sends; a device's own writes and kept
// rows are taken however its clock has moved.
func (s *Staged) Merge(e Entry, now time.Time, l Limits, skew bool) Outcome {
	switch {
	case !e.Valid(l):
		return Invalid
	case skew && e.TimeMs > uint64(now.Add(l.MaxSkew).UnixMilli()):
		return Ahead
	case e.Lapsed(now, l):
		return Lapsed
	}
	cur, ok := s.Get(e.ID)
	if ok && Compare(e, cur) <= 0 {
		return Lost
	}
	size := s.size + e.Size()
	count := s.count
	if ok {
		size -= cur.Size()
	} else {
		count++
	}
	if count > l.MaxEntries || size > l.MaxBytes {
		return Full
	}
	if s.over == nil {
		s.over = map[string]Entry{}
	}
	if _, staged := s.over[e.ID]; !staged {
		s.order = append(s.order, e.ID)
	}
	e.Value = bytes.Clone(e.Value)
	s.over[e.ID], s.size, s.count = e, size, count
	return Applied
}

// Commit applies the staged writes to the index.
func (s *Staged) Commit() {
	for _, id := range s.order {
		s.x.Set(s.over[id])
	}
	s.over, s.order = nil, nil
}
