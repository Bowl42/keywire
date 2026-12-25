package state

import (
	"context"
	"errors"
	"fmt"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/stateshared"
	"github.com/openvandra/keywire/go/observe"
)

// errTxEnded is a Tx used after its update returned.
var errTxEnded = errors.New("keywire: a state Tx used after its update ended")

// stateTx is the Tx of one update: writes to the persistent store go to
// st, live ones are staged in live, shared ones in their staged indexes,
// all checked against TxRows and TxBytes.
type stateTx struct {
	ctx       context.Context
	compacted int
	s         *State
	st        StoreTx
	live      *memTx
	staged    map[string]*stateshared.Staged
	// touched are the collections written; tombs counts the tombstones
	// added to each owned one.
	touched map[string]*collDecl
	tombs   map[string]int
	// feeds are the feeds appended to, trimmed or dropped; appended
	// their entries appended, and after their metas once retention ran.
	feeds    map[string]*feedDecl
	appended map[string][]FeedEntry
	after    map[string]feedAfter
	writes   int
	bytes    int
	now      time.Time
	done     bool
}

// Update changes state in one transaction: its writes commit together or
// not at all, then subscribers and watchers learn of them. It must not be
// called from a CommandHandler, which has its own Tx; an UnlockedHandler
// may call it.
func (s *State) Update(ctx context.Context, fn func(Tx) error) error {
	return s.updateTx(ctx, func(t *stateTx) error { return fn(t) })
}

// updateTx runs fn in one transaction of the persistent store, staging
// live and shared writes, then publishes them (spec/state.md, 2.8).
func (s *State) updateTx(ctx context.Context, fn func(*stateTx) error) error {
	return s.updatePurpose(ctx, "update", fn)
}

func (s *State) updatePurpose(ctx context.Context, purpose string, fn func(*stateTx) error) (result error) {
	var end observe.EndFunc
	var started time.Time
	var waited time.Duration
	var t *stateTx
	if s.opts.Observer != nil {
		result = errObservationPanic
		ctx, end = startObservation(s.opts.Observer, ctx, observe.Op{Name: "state.update", Attrs: []observe.Attr{observe.MS("purpose", purpose)}})
		started = time.Now()
		defer func() {
			e := observationEnd(ctx, result)
			e.Attrs = append(e.Attrs, observe.D("wait", waited))
			if errors.Is(result, errRecorded) && !errors.Is(result, ErrIndeterminate) {
				e.Attrs = append(e.Attrs, observe.B("replayed", true))
			}
			if t != nil {
				e.Attrs = append(e.Attrs, observe.I("compacted", int64(t.compacted)))
			}
			end(e)
		}()
	}
	s.update.Lock()
	if end != nil {
		waited = time.Since(started)
	}
	defer s.update.Unlock()
	if err := s.stopped(); err != nil {
		return err
	}
	err := s.store.Update(ctx, func(st StoreTx) error {
		t = &stateTx{ctx: ctx, s: s, st: st, touched: map[string]*collDecl{}, now: s.opts.Now()}
		err := fn(t)
		t.sealNative()
		if err != nil {
			return err
		}
		return t.finish()
	})
	if t != nil {
		t.done = true
	}
	if err != nil {
		if errors.Is(err, ErrIndeterminate) {
			s.stop(err)
		}
		return err
	}
	s.publish(t)
	return nil
}

// publish makes a committed update's live and shared writes visible, then
// wakes its observers. The caller holds the update lock.
func (s *State) publish(t *stateTx) {
	if t.live != nil {
		s.live.publish(t.live)
	}
	if len(t.staged) > 0 {
		s.mu.Lock()
		for name, st := range t.staged {
			// A collection closed meanwhile is being discarded: nothing
			// is published into it.
			if sc := s.shared[name]; sc.open {
				st.Commit()
			}
		}
		s.mu.Unlock()
	}
	if len(t.feeds) > 0 {
		keys := make([]string, 0, len(t.feeds))
		for name := range t.feeds {
			a := t.after[name]
			s.tails.committed(name, a.meta, a.held, t.appended[name])
			keys = append(keys, feedKey(name))
		}
		s.notify(keys...)
	}
	if len(t.touched) == 0 {
		return
	}
	keys := make([]string, 0, len(t.touched))
	shared := false
	for name, d := range t.touched {
		keys = append(keys, rowsKey(name))
		shared = shared || d.Mode == Shared
	}
	s.notify(keys...)
	if shared {
		s.schedulePush()
	}
}

// finish compacts the owned collections the transaction added tombstones
// to, within it, and refuses to commit into a shared collection closed
// meanwhile.
func (t *stateTx) finish() error {
	for name, n := range t.tombs {
		d := t.touched[name]
		tx := t.st
		if d.Storage == Live {
			tx = t.liveTx()
		}
		held, err := tx.Tombstones(name)
		if err != nil {
			return err
		}
		for i := 0; i < min(n, held-d.Tombstones); i++ {
			id, ok, err := tx.OldestTombstone(name)
			if err != nil || !ok {
				return err
			}
			if err := tx.Purge(name, id); err != nil {
				return err
			}
			t.compacted++
		}
	}
	for name := range t.staged {
		if err := t.s.sharedOpen(name); err != nil {
			return err
		}
	}
	return t.trimFeeds()
}

// Native is the store's own transaction handle, if it has one.
func (t *stateTx) Native() any {
	if n, ok := t.st.(NativeStoreTx); ok {
		return n.Native()
	}
	return nil
}

// sealNative ends the native handle the function given t could keep, before
// anything of the State's is written after it (spec/state.md, 4.1).
func (t *stateTx) sealNative() {
	if n, ok := t.st.(NativeStoreTx); ok {
		n.SealNative()
	}
}

func (t *stateTx) liveTx() *memTx {
	if t.live == nil {
		t.live = t.s.live.begin()
	}
	return t.live
}

func (t *stateTx) Get(collection, id string) ([]byte, bool, error) {
	if t.done {
		return nil, false, errTxEnded
	}
	d, err := t.s.decl(collection)
	if err != nil {
		return nil, false, err
	}
	if d.Mode == Shared {
		st, err := t.stagedFor(collection)
		if err != nil {
			return nil, false, err
		}
		e, ok := st.Get(id)
		if !ok || e.Deleted {
			return nil, false, nil
		}
		return e.Value, true, nil
	}
	tx := t.st
	if d.Storage == Live {
		tx = t.liveTx()
	}
	r, ok, err := tx.Get(collection, id)
	if err != nil || !ok || r.Deleted {
		return nil, false, err
	}
	return r.Data, true, nil
}

func (t *stateTx) Put(collection, id string, data []byte) error {
	return t.write(collection, id, data, false)
}

func (t *stateTx) Delete(collection, id string) error {
	return t.write(collection, id, nil, true)
}

func (t *stateTx) write(collection, id string, data []byte, deleted bool) error {
	if t.done {
		return errTxEnded
	}
	d, err := t.s.decl(collection)
	if err != nil {
		return err
	}
	maxID, maxValue := t.s.limits.MaxName, t.s.limits.MaxValue
	if d.Mode == Shared {
		maxID, maxValue = d.Shared.MaxID, d.Shared.MaxValue
	}
	if !stateshared.ValidName(id, maxID) || len(data) > maxValue {
		return fmt.Errorf("keywire: a state row id is 1 to %d bytes of UTF-8 with no control character, and its data at most %d bytes", maxID, maxValue)
	}
	if t.writes+1 > t.s.limits.TxRows || t.bytes+len(id)+len(data) > t.s.limits.TxBytes {
		return fmt.Errorf("%w: a transaction writes at most %d rows and %d bytes", ErrFull, t.s.limits.TxRows, t.s.limits.TxBytes)
	}
	data = cloneData(data)
	if d.Mode == Shared {
		return t.writeShared(d, collection, id, data, deleted)
	}
	tx := t.st
	if d.Storage == Live {
		tx = t.liveTx()
	}
	old, had, err := tx.Get(collection, id)
	if err != nil {
		return err
	}
	if deleted && (!had || old.Deleted) {
		return nil
	}
	if _, err := tx.Put(collection, Row{ID: id, Data: data, Deleted: deleted}); err != nil {
		return err
	}
	t.writes++
	t.bytes += len(id) + len(data)
	t.touched[collection] = d
	if deleted {
		if t.tombs == nil {
			t.tombs = map[string]int{}
		}
		t.tombs[collection]++
	}
	return nil
}

// Drop removes an owned collection whole, in the store of its storage
// class. The rows it removes do not count toward TxRows and TxBytes; the
// Drop itself does, as one row and its collection's name, so that what a
// transaction keeps of the collections it touched stays bounded.
func (t *stateTx) Drop(collection string) error {
	if t.done {
		return errTxEnded
	}
	d, err := t.s.decl(collection)
	if err != nil {
		return err
	}
	if d.Mode == Shared {
		return fmt.Errorf("%w: %q is shared: only an owned collection is dropped", ErrForbidden, collection)
	}
	if t.writes+1 > t.s.limits.TxRows || t.bytes+len(collection) > t.s.limits.TxBytes {
		return fmt.Errorf("%w: a transaction writes at most %d rows and %d bytes", ErrFull, t.s.limits.TxRows, t.s.limits.TxBytes)
	}
	tx := t.st
	if d.Storage == Live {
		tx = t.liveTx()
	}
	if err := tx.Drop(collection); err != nil {
		return err
	}
	t.writes++
	t.bytes += len(collection)
	// Its tombstones went with it: none is left to compact.
	delete(t.tombs, collection)
	t.touched[collection] = d
	return nil
}

func (t *stateTx) stagedFor(collection string) (*stateshared.Staged, error) {
	if st := t.staged[collection]; st != nil {
		return st, nil
	}
	s := t.s
	s.mu.Lock()
	sc := s.shared[collection]
	err := s.stoppedLocked()
	if err == nil && !sc.open {
		err = sc.err
	}
	var st *stateshared.Staged
	if err == nil {
		st = sc.index.Stage()
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if t.staged == nil {
		t.staged = map[string]*stateshared.Staged{}
	}
	t.staged[collection] = st
	return st, nil
}

func (t *stateTx) writeShared(d *collDecl, collection, id string, data []byte, deleted bool) error {
	st, err := t.stagedFor(collection)
	if err != nil {
		return err
	}
	self := t.s.self
	if d.Allow != nil && !d.Allow(self, id) {
		return fmt.Errorf("%w: Allow refuses this device %q", ErrForbidden, id)
	}
	if cur, ok := st.Get(id); deleted && (!ok || cur.Deleted) {
		return nil
	}
	tm, c := st.Next(t.now)
	e := stateshared.Entry{ID: id, Value: data, Deleted: deleted, TimeMs: tm, Counter: c, Writer: self}
	switch st.Merge(e, t.now, d.limits, false) {
	case stateshared.Applied:
	case stateshared.Full:
		return fmt.Errorf("%w: collection %q holds at most %d rows and %d bytes", ErrFull, collection, d.Shared.MaxEntries, d.Shared.MaxBytes)
	default:
		return fmt.Errorf("keywire: the write to %q was not taken", collection)
	}
	if _, err := t.st.Put(collection, sharedRow(e)); err != nil {
		return err
	}
	t.writes++
	t.bytes += len(id) + len(data)
	t.touched[collection] = d
	return nil
}

// sharedRow is a shared entry as the store keeps it.
func sharedRow(e stateshared.Entry) Row {
	return Row{ID: e.ID, Data: e.Value, Deleted: e.Deleted, Stamp: Stamp{TimeMs: e.TimeMs, Counter: e.Counter, Writer: keywire.Key(e.Writer)}}
}

// sharedEntry is a stored shared row as an entry.
func sharedEntry(r Row) stateshared.Entry {
	return stateshared.Entry{ID: r.ID, Value: r.Data, Deleted: r.Deleted, TimeMs: r.Stamp.TimeMs, Counter: r.Stamp.Counter, Writer: r.Stamp.Writer}
}
