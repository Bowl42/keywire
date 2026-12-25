package state

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/statepb"
	"github.com/openvandra/keywire/go/internal/stateshared"
	"github.com/openvandra/keywire/go/internal/statewire"
	"github.com/openvandra/keywire/go/observe"
	"google.golang.org/protobuf/proto"
)

// connSync is what the State keeps of one connection: its shared sync
// exchanges and their runner, and its open channels.
type connSync struct {
	slots    chan struct{}
	channels chan struct{}
	runner   runner
}

// conn is c's connSync, made if c is still open and the State serving.
func (s *State) conn(c *keywire.Conn) *connSync {
	s.mu.Lock()
	defer s.mu.Unlock()
	cs := s.conns[c]
	if cs == nil {
		if s.closed || s.stopErr != nil {
			return nil
		}
		select {
		case <-c.Done():
			return nil
		default:
		}
		cs = &connSync{slots: make(chan struct{}, s.limits.SyncsPerConn), channels: make(chan struct{}, s.limits.ChannelsPerConn)}
		s.conns[c] = cs
	}
	return cs
}

func (s *State) connected(c *keywire.Conn, dialer bool) {
	cs := s.conn(c)
	if cs == nil || c.Peer().Role == keywire.RoleGuest || len(s.names) == 0 {
		return
	}
	cs.runner.start(func() { s.initiate(c, cs) }, func() bool {
		local, remote, ok := c.Admitted()
		return ok && local == keywire.RoleOwner && remote == keywire.RoleOwner
	}, s.opts.Interval, dialer)
}

func (s *State) ended(c *keywire.Conn) {
	s.mu.Lock()
	cs := s.conns[c]
	delete(s.conns, c)
	s.mu.Unlock()
	if cs != nil {
		cs.runner.stop()
		// What it carried, or was to, may be lost: the connection that
		// now carries the peer's new streams catches up.
		s.syncPrimary(c.Peer().Key)
	}
}

// syncPrimary has the connection to key that new streams take run one
// more exchange, for a change an extra path or one that ended was to
// carry.
func (s *State) syncPrimary(key keywire.Key) {
	s.mu.Lock()
	var conns []*keywire.Conn
	var syncs []*connSync
	for c, cs := range s.conns {
		if c.Peer().Key == key {
			conns, syncs = append(conns, c), append(syncs, cs)
		}
	}
	s.mu.Unlock()
	for i, c := range conns {
		if c.Primary() {
			syncs[i].runner.askTrigger(syncTriggerChange)
			return
		}
	}
}

// connTo returns the current connection to the device with key, if the
// State's extension runs on one.
func (s *State) connTo(key keywire.Key) (*keywire.Conn, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var found *keywire.Conn
	for c := range s.conns {
		select {
		case <-c.Done():
			continue
		default:
		}
		if c.Peer().Key == key {
			found = c
		}
	}
	return found, found != nil
}

// schedulePush has every connection sync, Debounce after the last change.
func (s *State) schedulePush() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	if s.push == nil {
		s.push = time.AfterFunc(s.opts.Debounce, s.pushAll)
	} else {
		s.push.Reset(s.opts.Debounce)
	}
}

func (s *State) pushAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, cs := range s.conns {
		cs.runner.askTrigger(syncTriggerChange)
	}
}

// initiate opens one exchange on c, unless as many as it takes run, or c
// is an extra path to its peer: sync runs once per peer, on the
// connection new streams to it take, which every change asks too.
func (s *State) initiate(c *keywire.Conn, cs *connSync) {
	if !c.Primary() {
		return
	}
	select {
	case cs.slots <- struct{}{}:
		defer func() { <-cs.slots }()
	default:
		if s.opts.Observer != nil {
			s.busy(s.ctx, "syncs_per_conn", "sync_open")
		}
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, s.opts.SyncTimeout)
	defer cancel()
	var requestEnd observe.EndFunc
	var requestErr error
	var requestAttrs []observe.Attr
	if s.opts.Observer != nil {
		ctx, requestEnd = s.opts.Observer.Start(ctx, observe.Op{Name: "state.request", Attrs: []observe.Attr{observe.MS("kind", "sync_open"), observe.S("peer", c.Peer().Key.String())}})
		defer func() {
			e := observationEnd(ctx, requestErr)
			e.Attrs = append(e.Attrs, requestAttrs...)
			requestEnd(e)
		}()
	}
	var opts []keywire.StreamOption
	if s.syncCompress {
		opts = append(opts, keywire.WithCompression())
	}
	st, err := c.OpenExtensionStream(ctx, s.opts.Service, opts...)
	if err != nil {
		requestErr = err
		return
	}
	if requestEnd != nil {
		requestAttrs = streamAttrs(st)
	}
	st.SetWriteCompression(false)
	stop := context.AfterFunc(ctx, func() { st.Reset(codeRefused) })
	defer stop()
	if err := s.exchange(ctx, c, newConv(st, s.frame, s.dec), nil); err != nil {
		requestErr = err
		st.Reset(codeInvalid)
		return
	}
	_ = st.Close()
}

// serveSync answers an exchange the peer opened.
func (s *State) serveSync(ctx context.Context, c *keywire.Conn, x *conv, open *statepb.SyncSummary) {
	cs := s.conn(c)
	if cs == nil {
		x.st.Reset(codeRefused)
		return
	}
	select {
	case cs.slots <- struct{}{}:
		defer func() { <-cs.slots }()
	default:
		if s.opts.Observer != nil {
			s.busy(ctx, "syncs_per_conn", "sync_open")
		}
		x.st.Reset(codeRefused)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, s.opts.SyncTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { x.st.Reset(codeRefused) })
	defer stop()
	if err := s.exchange(ctx, c, x, open); err != nil {
		x.st.Reset(codeInvalid)
		return
	}
	_ = x.st.Close()
}

// mayShare reports whether d syncs between this device in role local and
// a peer in role remote, both admitted.
func mayShare(d *collDecl, local, remote keywire.Role) bool {
	if d.Participants == Owners {
		return local == keywire.RoleOwner && remote == keywire.RoleOwner
	}
	return true
}

// syncable are the shared collections, ascending, open and syncing with
// c's peer now.
func (s *State) syncable(c *keywire.Conn) []string {
	local, remote, ok := c.Admitted()
	if !ok {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, name := range s.names {
		if sc := s.shared[name]; sc.open && mayShare(sc.decl, local, remote) {
			out = append(out, name)
		}
	}
	return out
}

// sharer is a connection as the shared exchange judges it: a
// *keywire.Conn, or a stand-in in tests.
type sharer interface {
	Admitted() (local, remote keywire.Role, ok bool)
	Peer() keywire.Peer
}

// stillShares reports whether collection still syncs with c's peer.
func (s *State) stillShares(c sharer, collection string) bool {
	local, remote, ok := c.Admitted()
	if !ok {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sc := s.shared[collection]
	return s.stoppedLocked() == nil && sc.open && mayShare(sc.decl, local, remote)
}

var errSync = errors.New("keywire: invalid state sync exchange")

type digests = [stateshared.Buckets][32]byte

// exchange runs one anti-entropy exchange on x: as its opener if open is
// nil, else answering open (spec/state.md, 5.3).
func (s *State) exchange(ctx context.Context, c *keywire.Conn, x *conv, open *statepb.SyncSummary) (result error) {
	if s.opts.Observer != nil {
		counts := &syncObservation{}
		x.syncCounts = counts
		ctx = context.WithValue(ctx, syncObservationKey{}, counts)
		side, trigger, triggers := "responder", "request", "request"
		if open == nil {
			side = "opener"
			cs := s.conn(c)
			mask := syncTriggerRound
			if cs != nil {
				cs.runner.mu.Lock()
				mask = cs.runner.active
				cs.runner.mu.Unlock()
			}
			trigger, triggers = syncTriggers(mask)
		}
		attrs := append(streamAttrs(x.st), observe.S("peer", c.Peer().Key.String()), observe.MS("side", side), observe.MS("trigger", trigger), observe.S("triggers", triggers))
		var end observe.EndFunc
		ctx, end = s.opts.Observer.Start(ctx, observe.Op{Name: "state.sync", Attrs: attrs})
		ctx = context.WithValue(ctx, observationAttrsKey{}, streamAttrs(x.st))
		defer func() {
			e := observationEnd(ctx, result)
			e.Attrs = append(e.Attrs, observe.I("sent", counts.sent), observe.I("received", counts.received), observe.I("merged", counts.merged), observe.I("purged", counts.purged))
			end(e)
		}()
	}
	var colls []string
	var remote map[string]digests
	if open == nil {
		mine := s.syncable(c)
		if err := s.purgeLapsed(ctx, mine); err != nil {
			return err
		}
		if err := x.sendRequest(ctx, s.opts.Observer, &statepb.Envelope{Body: &statepb.Envelope_SyncOpen{SyncOpen: s.summary(mine)}}); err != nil {
			return err
		}
		env, err := x.recv(true)
		if err != nil {
			return err
		}
		sum := env.GetSyncSummary()
		if sum == nil {
			return errSync
		}
		if remote, colls, err = readSummary(sum, s.limits.MaxName); err != nil {
			return err
		}
		named := map[string]bool{}
		for _, name := range mine {
			named[name] = true
		}
		for _, name := range colls {
			if !named[name] {
				return errSync
			}
		}
	} else {
		theirs, names, err := readSummary(open, s.limits.MaxName)
		if err != nil {
			return err
		}
		mine := map[string]bool{}
		for _, name := range s.syncable(c) {
			mine[name] = true
		}
		remote = map[string]digests{}
		for _, name := range names {
			if mine[name] {
				colls = append(colls, name)
				remote[name] = theirs[name]
			}
		}
		if err := s.purgeLapsed(ctx, colls); err != nil {
			return err
		}
		if err := x.send(&statepb.Envelope{Body: &statepb.Envelope_SyncSummary{SyncSummary: s.summary(colls)}}); err != nil {
			return err
		}
	}
	sent := make(chan error, 1)
	go func() {
		err := s.sendEntries(c, x, colls, remote)
		if err == nil {
			err = x.st.CloseWrite()
		}
		if err != nil {
			x.st.Reset(codeInvalid)
		}
		sent <- err
	}()
	err := s.receiveEntries(ctx, c, x, colls)
	if err != nil {
		x.st.Reset(codeInvalid)
	}
	if serr := <-sent; err == nil {
		err = serr
	}
	if err != nil {
		return err
	}
	if _, role, ok := c.Admitted(); ok && role == keywire.RoleOwner {
		s.markSynced(colls)
	}
	return nil
}

// readSummary reads a summary's collections and digests: ascending,
// distinct names, each with 16 digests of 32 bytes.
func readSummary(m *statepb.SyncSummary, maxName int) (map[string]digests, []string, error) {
	out := make(map[string]digests, len(m.GetCollections()))
	names := make([]string, 0, len(m.GetCollections()))
	for i, cd := range m.GetCollections() {
		name := cd.GetCollection()
		if !validName(name, maxName) || i > 0 && names[i-1] >= name || len(cd.GetBuckets()) != stateshared.Buckets {
			return nil, nil, errSync
		}
		var d digests
		for b, sum := range cd.GetBuckets() {
			if len(sum) != 32 {
				return nil, nil, errSync
			}
			d[b] = [32]byte(sum)
		}
		out[name] = d
		names = append(names, name)
	}
	return out, names, nil
}

// summary is the digests of collections, ascending.
func (s *State) summary(collections []string) *statepb.SyncSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := &statepb.SyncSummary{}
	for _, name := range collections {
		cd := &statepb.CollectionDigests{Collection: name, Buckets: make([][]byte, stateshared.Buckets)}
		var d digests
		if sc := s.shared[name]; sc.open {
			d = sc.index.Digests()
		}
		for b := range d {
			cd.Buckets[b] = d[b][:]
		}
		m.Collections = append(m.Collections, cd)
	}
	return m
}

// markSynced marks collections synced, having completed an exchange with
// an owner, and wakes their watchers.
func (s *State) markSynced(collections []string) {
	var keys []string
	s.mu.Lock()
	for _, name := range collections {
		if sc := s.shared[name]; sc.open && !sc.synced {
			sc.synced = true
			keys = append(keys, rowsKey(name))
		}
	}
	s.mu.Unlock()
	if len(keys) > 0 {
		s.notify(keys...)
	}
}

// sharedCompressed reports whether the shared collection name is
// declared compressed.
func (s *State) sharedCompressed(name string) bool {
	d, err := s.decl(name)
	return err == nil && d.Compress
}

// sendEntries sends the entries of every bucket of collections whose
// digest differs from remote's, collection by collection.
func (s *State) sendEntries(c *keywire.Conn, x *conv, collections []string, remote map[string]digests) error {
	for _, name := range collections {
		if !s.stillShares(c, name) {
			return errSync
		}
		s.mu.Lock()
		var entries []stateshared.Entry
		if sc := s.shared[name]; sc.open {
			entries = sc.index.Differing(remote[name])
		}
		s.mu.Unlock()
		for len(entries) > 0 {
			batch := &statepb.SyncBatch{Collection: name}
			size := proto.Size(batch)
			for _, e := range entries[:min(statewire.BatchEntries, len(entries))] {
				m := toWire(e)
				n := proto.Size(m)
				field := 1 + int(statewire.Varint(uint64(n))) + n
				if len(batch.Entries) > 0 && size+field > stateshared.BatchFill {
					break
				}
				batch.Entries = append(batch.Entries, m)
				size += field
			}
			if !s.stillShares(c, name) {
				return errSync
			}
			// Each collection's batches are compressed as it declares:
			// the others go plain, out of the compression context.
			x.st.SetWriteCompression(s.sharedCompressed(name))
			err := x.send(&statepb.Envelope{Body: &statepb.Envelope_SyncBatch{SyncBatch: batch}})
			x.st.SetWriteCompression(false)
			if err != nil {
				return err
			}
			entries = entries[len(batch.Entries):]
		}
	}
	return nil
}

func toWire(e stateshared.Entry) *statepb.SharedEntry {
	return &statepb.SharedEntry{Id: e.ID, Value: e.Value, Deleted: e.Deleted, TimeMs: e.TimeMs, Counter: e.Counter, Writer: e.Writer[:]}
}

// receiveEntries reads the peer's batches until it closes its side,
// merging each as it comes.
func (s *State) receiveEntries(ctx context.Context, c *keywire.Conn, x *conv, collections []string) error {
	in := map[string]bool{}
	for _, name := range collections {
		in[name] = true
	}
	current, last := "", ""
	count, size := 0, 0
	for {
		env, err := x.recv(false)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		batch := env.GetSyncBatch()
		if batch == nil || len(batch.GetEntries()) == 0 {
			return errSync
		}
		name := batch.GetCollection()
		if !in[name] || name < current {
			return errSync
		}
		if name != current {
			current, last, count, size = name, "", 0, 0
		}
		if len(batch.GetEntries()) > 1 && proto.Size(batch) > stateshared.BatchFill {
			return errSync
		}
		d := s.shared[name].decl
		entries := make([]stateshared.Entry, 0, len(batch.GetEntries()))
		for _, w := range batch.GetEntries() {
			if len(w.GetWriter()) != 32 {
				return errSync
			}
			e := stateshared.Entry{ID: w.GetId(), Value: w.GetValue(), Deleted: w.GetDeleted(), TimeMs: w.GetTimeMs(), Counter: w.GetCounter(), Writer: [32]byte(w.GetWriter())}
			// An entry of a shape no device takes breaks the protocol; one
			// past only this device's limits is left at merging.
			if !e.Valid(s.wireLimits) || last != "" && e.ID <= last {
				return errSync
			}
			last = e.ID
			count, size = count+1, size+e.Size()
			if count > d.Shared.MaxEntries || size > d.Shared.MaxBytes {
				return errSync
			}
			entries = append(entries, e)
		}
		if err := s.merge(ctx, c, d, entries); err != nil {
			return err
		}
	}
}

// merge takes entries the peer of c sent into collection d, in one
// transaction. Both ends' roles are checked inside it, under the update
// lock, so a batch that waited behind other writes is judged by the roles
// current when it commits, not when it arrived.
func (s *State) merge(ctx context.Context, c sharer, d *collDecl, entries []stateshared.Entry) error {
	if len(entries) == 0 {
		return nil
	}
	var merged int64
	err := s.updatePurpose(ctx, "merge", func(t *stateTx) error {
		if !s.stillShares(c, d.Name) {
			return errSync
		}
		if _, remote, _ := c.Admitted(); remote != keywire.RoleOwner {
			// A member gives only its own writes, as Allow permits.
			peer := c.Peer().Key
			taken := make([]stateshared.Entry, 0, len(entries))
			for _, e := range entries {
				if keywire.Key(e.Writer) == peer && (d.Allow == nil || d.Allow(peer, e.ID)) {
					taken = append(taken, e)
				}
			}
			entries = taken
		}
		st, err := t.stagedFor(d.Name)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if st.Merge(e, t.now, d.limits, true) != stateshared.Applied {
				continue
			}
			if _, err := t.st.Put(d.Name, sharedRow(e)); err != nil {
				return err
			}
			t.touched[d.Name] = d
			if s.opts.Observer != nil {
				merged++
			}
		}
		return nil
	})
	if err == nil && s.opts.Observer != nil {
		if counts, ok := ctx.Value(syncObservationKey{}).(*syncObservation); ok {
			counts.merged += merged
		}
	}
	return err
}

// testHookPurge, set only by tests, runs as purgeLapsed starts.
var testHookPurge func()

// purgeLapsed purges the deletions of collections older than Retention.
func (s *State) purgeLapsed(ctx context.Context, collections []string) (result error) {
	var began time.Time
	var wait time.Duration
	if s.opts.Observer != nil {
		var end observe.EndFunc
		ctx, end = startObservation(s.opts.Observer, ctx, observe.Op{Name: "state.update", Attrs: []observe.Attr{observe.MS("purpose", "purge")}})
		began = time.Now()
		defer func() { e := observationEnd(ctx, result); e.Attrs = append(e.Attrs, observe.D("wait", wait)); end(e) }()
	}
	if testHookPurge != nil {
		testHookPurge()
	}
	// The update lock is taken before choosing, so no write can replace a
	// chosen tombstone before it is purged.
	s.update.Lock()
	if s.opts.Observer != nil {
		wait = time.Since(began)
	}
	defer s.update.Unlock()
	if err := s.stopped(); err != nil {
		return err
	}
	now := s.opts.Now()
	lapsed := map[string][]string{}
	s.mu.Lock()
	for _, name := range collections {
		if sc := s.shared[name]; sc.open {
			if ids := sc.index.Lapsed(now, sc.decl.limits); len(ids) > 0 {
				lapsed[name] = ids
			}
		}
	}
	s.mu.Unlock()
	if len(lapsed) == 0 {
		return nil
	}
	err := s.store.Update(ctx, func(tx StoreTx) error {
		for name, ids := range lapsed {
			for _, id := range ids {
				if err := tx.Purge(name, id); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrIndeterminate) {
			s.stop(err)
		}
		return err
	}
	keys := make([]string, 0, len(lapsed))
	s.mu.Lock()
	for name, ids := range lapsed {
		if sc := s.shared[name]; sc.open {
			for _, id := range ids {
				sc.index.Remove(id)
				if s.opts.Observer != nil {
					if counts, ok := ctx.Value(syncObservationKey{}).(*syncObservation); ok {
						counts.purged++
					}
				}
			}
		}
		keys = append(keys, rowsKey(name))
	}
	s.mu.Unlock()
	s.notify(keys...)
	return nil
}

// runner runs one connection's sync exchanges one at a time, holding no
// goroutine while idle. Asks that come while one runs, or before the
// runner starts, fold into one more run.
type runner struct {
	pending, active uint8
	mu              sync.Mutex
	run             func()
	due             func() bool
	interval        time.Duration
	timer           *time.Timer
	running         bool
	again           bool
	stopped         bool
}

// start runs run when asked, now if now is set, and every interval while
// due reports true, until stop.
func (r *runner) start(run func(), due func() bool, interval time.Duration, now bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped || r.run != nil {
		return
	}
	r.run, r.due, r.interval = run, due, interval
	r.timer = time.AfterFunc(interval, r.tick)
	if now {
		r.pending |= syncTriggerConnect
	}
	if now || r.again {
		r.again = false
		r.goLocked()
	}
}

func (r *runner) tick() {
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		return
	}
	r.timer.Reset(r.interval)
	r.mu.Unlock()
	if r.due() {
		r.askTrigger(syncTriggerRound)
	}
}

// askTrigger has the runner run once more, after any run in progress,
// noting why.
func (r *runner) askTrigger(trigger uint8) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pending |= trigger
	switch {
	case r.stopped:
	case r.run == nil || r.running:
		r.again = true
	default:
		r.goLocked()
	}
}

func (r *runner) goLocked() {
	r.running = true
	r.active, r.pending = r.pending, 0
	go r.loop()
}

func (r *runner) loop() {
	for {
		r.run()
		r.mu.Lock()
		if !r.again || r.stopped {
			r.running = false
			r.mu.Unlock()
			return
		}
		r.again = false
		r.active, r.pending = r.pending, 0
		r.mu.Unlock()
	}
}

// stop ends the runner; a run in progress finishes.
func (r *runner) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = true
	if r.timer != nil {
		r.timer.Stop()
	}
}

const (
	syncTriggerConnect uint8 = 1 << iota
	syncTriggerChange
	syncTriggerRound
)
