package main

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/openvandra/keywire/go/state"
	"github.com/openvandra/keywire/go/state/sqlitestore"
	_ "modernc.org/sqlite"
)

// Collections: each run's live row is "row" in live/<run>; its terminal
// rows go to done/<run>, one per cycle; small writer i writes to small/<i>.
func liveColl(r int) string  { return "live/" + strconv.Itoa(r) }
func doneColl(r int) string  { return "done/" + strconv.Itoa(r) }
func smallColl(i int) string { return "small/" + strconv.Itoa(i) }

const liveID = "row"

// report is what one scenario measured. Plan latencies run from a write's
// planned time to the end of its Update, so they include waiting for the
// State's update lock and any lateness; Tx latencies are the Update call
// alone. Delivery latencies run from the planned time of the row's tick to
// the watcher or client holding the batch.
type report struct {
	Config  config
	Pragmas string

	Planned, Completed, Late int64         // live and terminal ticks
	Drain                    time.Duration // last write's commit end past the planned end
	LiveTx, LivePlan         summary
	TermTx, TermPlan         summary
	Small                    []summary

	LocalDelivery  summary // fast local watchers
	LocalBytes     int64   // fast and slow local watchers
	ClientDelivery summary
	ClientBytes    int64
	Reconnects     summary // drop to every subscription's first batch again
	Delivery       deliveryDrain

	Elapsed     time.Duration // load start to the last write's end
	PeakHeap    uint64        // sampled HeapInuse
	MaxRSS      uint64        // bytes, the whole process; 0 where unknown
	Subscribers int

	// loadEnd is load start to the moment every writer had returned: the
	// delivery drain is timed from it, and every commit ended before it.
	loadEnd time.Duration
}

type stats struct {
	planned, completed, late atomic.Int64
	lastEnd                  atomic.Int64 // ns since base
	liveTx, livePlan         histogram
	termTx, termPlan         histogram
	small                    []histogram
	localDelivery            histogram
	localBytes               atomic.Int64
	clientDelivery           histogram
	clientBytes              atomic.Int64
	reconnects               histogram
	prog                     *progress
	loadDone                 chan struct{} // closed when every write has ended
	delay                    time.Duration
}

// pause waits a test's delay, before a batch is taken.
func (s *stats) pause(ctx context.Context) bool {
	return s.delay == 0 || sleepUntil(ctx, time.Now().Add(s.delay))
}

// noteEnd records a commit's end, as time since base.
func (s *stats) noteEnd(at time.Duration) {
	for {
		old := s.lastEnd.Load()
		if int64(at) <= old || s.lastEnd.CompareAndSwap(old, int64(at)) {
			return
		}
	}
}

// failer keeps the first error and cancels the scenario.
type failer struct {
	once   sync.Once
	err    error
	cancel context.CancelFunc
}

func (f *failer) fail(err error) {
	f.once.Do(func() { f.err = err; f.cancel() })
}

func openDB(ctx context.Context, c config) (*sql.DB, string, func(), error) {
	dir, cleanup := c.Dir, func() {}
	if dir == "" {
		d, err := os.MkdirTemp("", "livebench")
		if err != nil {
			return nil, "", nil, err
		}
		dir, cleanup = d, func() { _ = os.RemoveAll(d) }
	} else if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return nil, "", nil, fmt.Errorf("-dir %q is not a directory", dir)
	}
	path := filepath.Join(dir, "livebench.db")
	if _, err := os.Stat(path); err == nil {
		cleanup()
		return nil, "", nil, fmt.Errorf("%s exists; livebench starts from an empty database", path)
	}
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=busy_timeout(5000)"
	if c.FullFsync {
		dsn += "&_pragma=fullfsync(1)&_pragma=checkpoint_fullfsync(1)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		cleanup()
		return nil, "", nil, err
	}
	db.SetMaxOpenConns(c.Pool)
	pragmas := ""
	for _, p := range []string{"journal_mode", "synchronous", "fullfsync", "checkpoint_fullfsync"} {
		var v string
		if err := db.QueryRowContext(ctx, "PRAGMA "+p).Scan(&v); err != nil {
			_ = db.Close()
			cleanup()
			return nil, "", nil, err
		}
		pragmas += fmt.Sprintf("%s=%s ", p, v)
		if c.FullFsync && p == "fullfsync" && v != "1" {
			_ = db.Close()
			cleanup()
			return nil, "", nil, errors.New("PRAGMA fullfsync did not take")
		}
	}
	files := []string{path, path + "-wal", path + "-shm"}
	return db, pragmas[:len(pragmas)-1], func() {
		_ = db.Close()
		if c.Dir != "" {
			for _, f := range files {
				_ = os.Remove(f)
			}
		}
		cleanup()
	}, nil
}

func run(ctx context.Context, c config) (*report, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	db, pragmas, closeDB, err := openDB(ctx, c)
	if err != nil {
		return nil, err
	}
	defer closeDB()
	store, err := sqlitestore.Open(ctx, db, sqlitestore.Options{})
	if err != nil {
		return nil, err
	}
	st, err := state.Open(ctx, state.Options{Store: store, Collections: []state.Collection{
		{Name: "live/", Prefix: true, Mode: state.Owned, Storage: state.Live, Access: state.Members},
		{Name: "done/", Prefix: true, Mode: state.Owned, Access: state.Members},
		{Name: "small/", Prefix: true, Mode: state.Owned, Access: state.Members},
	}})
	if err != nil {
		return nil, err
	}
	defer func() { _ = st.Close() }()

	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	f := &failer{cancel: cancel}
	s := &stats{small: make([]histogram, len(c.Small)), prog: newProgress(c), loadDone: make(chan struct{}), delay: c.delay}
	var bg sync.WaitGroup

	// Network clients connect and sync before the load starts.
	var fan *fanout
	if c.Clients > 0 {
		if fan, err = startFanout(sctx, c, st, s, f); err != nil {
			return nil, err
		}
		defer fan.close() // on the error paths; closing twice is a no-op
	}
	base := time.Now()
	if fan != nil {
		fan.begin(base, &bg)
	}
	for r := range c.Runs {
		for _, slow := range []bool{false, true} {
			sub, err := st.Watch(sctx, liveColl(r), nil)
			if err != nil {
				cancel()
				bg.Wait()
				return nil, err
			}
			idx := s.prog.localIndex(r, slow)
			bg.Go(func() { watchLocal(sctx, c, sub, slow, idx, base, s) })
		}
	}

	var load sync.WaitGroup
	end := base.Add(c.Duration)
	for r := range c.Runs {
		load.Go(func() { runLoad(sctx, c, st, r, base, end, s, f) })
	}
	for i, every := range c.Small {
		load.Go(func() { smallLoad(sctx, c, st, i, every, base, end, s, f) })
	}
	var peak atomic.Uint64
	memDone := make(chan struct{})
	go func() {
		defer close(memDone)
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		for {
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			peak.Store(max(peak.Load(), m.HeapInuse))
			select {
			case <-t.C:
			case <-sctx.Done():
				return
			}
		}
	}()
	load.Wait()
	loadEnd := time.Now()
	close(s.loadDone)
	// Every subscriber takes its collection's last version, within the
	// drain deadline, before the readers stop; then all of them are
	// joined before anything is sampled.
	// f.err is read only once its writers are joined; a failure cancels
	// sctx, which is safe to read while they run.
	var delivery deliveryDrain
	if sctx.Err() == nil {
		heads, err := finalHeads(sctx, st, c.Runs)
		if err != nil {
			f.fail(err)
		} else {
			delivery = s.prog.wait(sctx, heads, loadEnd, c.Drain)
		}
	}
	cancel()
	bg.Wait()
	if fan != nil {
		fan.close()
	}
	<-memDone
	if f.err != nil {
		return nil, f.err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	last := time.Duration(s.lastEnd.Load())
	rep := &report{
		Config: c, Pragmas: pragmas,
		Planned: s.planned.Load(), Completed: s.completed.Load(), Late: s.late.Load(),
		Drain:  max(0, last-c.Duration),
		LiveTx: s.liveTx.summary(), LivePlan: s.livePlan.summary(),
		TermTx: s.termTx.summary(), TermPlan: s.termPlan.summary(),
		LocalDelivery: s.localDelivery.summary(), LocalBytes: s.localBytes.Load(),
		ClientDelivery: s.clientDelivery.summary(), ClientBytes: s.clientBytes.Load(),
		Reconnects: s.reconnects.summary(), Delivery: delivery,
		Elapsed: max(last, c.Duration), PeakHeap: peak.Load(), MaxRSS: maxRSS(),
		Subscribers: 2*c.Runs + c.Clients*c.Runs,
		loadEnd:     loadEnd.Sub(base),
	}
	for i := range s.small {
		rep.Small = append(rep.Small, s.small[i].summary())
	}
	return rep, nil
}

// sleepUntil waits for t, reporting false if ctx ends first.
func sleepUntil(ctx context.Context, t time.Time) bool {
	d := time.Until(t)
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// runLoad is one run: every tick it rewrites its live row, one grow step
// longer, until the row would pass the cap (after Hold ticks at the cap,
// if set); that tick writes a persistent terminal row and deletes the
// live row in one Update, and the next cycle starts. Ticks follow their
// planned times; a tick reached late runs at once, so a backlog shows as
// lateness, not as fewer writes.
func runLoad(ctx context.Context, c config, st *state.State, r int, base, end time.Time, s *stats, f *failer) {
	capBytes, grow := c.CapKiB<<10, c.GrowKiB<<10
	buf := make([]byte, header+capBytes)
	for i := header; i < len(buf); i++ {
		buf[i] = byte('a' + (i+r)%26)
	}
	coll, done := liveColl(r), doneColl(r)
	n, held, cycle := 0, 0, 0
	for k := uint64(1); ; k++ {
		at := time.Duration(k) * c.Tick
		planned := base.Add(at)
		if planned.After(end) {
			return
		}
		s.planned.Add(1)
		if time.Now().After(planned) {
			s.late.Add(1) // the previous tick ran past this one's planned time
		}
		if !sleepUntil(ctx, planned) {
			return
		}
		n += grow
		if n > capBytes && held < c.Hold {
			n, held = capBytes, held+1
		}
		binary.BigEndian.PutUint64(buf[0:8], k)
		binary.BigEndian.PutUint64(buf[8:16], uint64(at))
		terminal := n > capBytes
		t0 := time.Now()
		var err error
		if terminal {
			cycle++
			id := strconv.Itoa(cycle)
			row := buf[:header+capBytes]
			err = st.Update(ctx, func(tx state.Tx) error {
				if err := tx.Put(done, id, row); err != nil {
					return err
				}
				return tx.Delete(coll, liveID)
			})
		} else {
			row := buf[:header+n]
			err = st.Update(ctx, func(tx state.Tx) error { return tx.Put(coll, liveID, row) })
		}
		if err != nil {
			if ctx.Err() == nil {
				f.fail(fmt.Errorf("run %d: %w", r, err))
			}
			return
		}
		t1 := time.Now()
		s.completed.Add(1)
		s.noteEnd(t1.Sub(base))
		if terminal {
			s.termTx.add(t1.Sub(t0))
			s.termPlan.add(t1.Sub(planned))
			n, held = 0, 0
		} else {
			s.liveTx.add(t1.Sub(t0))
			s.livePlan.add(t1.Sub(planned))
		}
	}
}

// smallLoad is small writer i: one new persistent row every interval.
func smallLoad(ctx context.Context, c config, st *state.State, i int, every time.Duration, base, end time.Time, s *stats, f *failer) {
	data := make([]byte, c.SmallSize)
	coll := smallColl(i)
	for k := 1; ; k++ {
		planned := base.Add(time.Duration(k) * every)
		if planned.After(end) || !sleepUntil(ctx, planned) {
			return
		}
		id := strconv.Itoa(k)
		if err := st.Update(ctx, func(tx state.Tx) error { return tx.Put(coll, id, data) }); err != nil {
			if ctx.Err() == nil {
				f.fail(fmt.Errorf("small writer %d: %w", i, err))
			}
			return
		}
		now := time.Now()
		s.noteEnd(now.Sub(base))
		s.small[i].add(now.Sub(planned))
	}
}

// delivered measures a batch's live row, if it brings one: its bytes, and
// the time since its tick was planned.
func delivered(b state.Batch, base time.Time) (bytes int64, lag time.Duration, ok bool) {
	now := time.Since(base)
	for _, row := range b.Rows {
		bytes += int64(len(row.Data))
		if row.Deleted || len(row.Data) < header {
			continue
		}
		at := time.Duration(binary.BigEndian.Uint64(row.Data[8:16]))
		lag, ok = now-at, true
	}
	return bytes, lag, ok
}

// watchLocal follows one live collection on the State itself; the slow
// watcher pauses after each batch, standing for a slow reader whose rows
// coalesce.
func watchLocal(ctx context.Context, c config, sub *state.Subscription, slow bool, idx int, base time.Time, s *stats) {
	defer func() { _ = sub.Close() }()
	for {
		b, err := sub.Next(ctx)
		if err != nil {
			return
		}
		if !slow && !s.pause(ctx) {
			return
		}
		n, lag, ok := delivered(b, base)
		s.localBytes.Add(n)
		if !slow && ok {
			s.localDelivery.add(lag)
		}
		s.prog.reached(idx, b.Cursor.Seq)
		if slow && !sleepUntil(ctx, time.Now().Add(c.Slow)) {
			return
		}
	}
}
