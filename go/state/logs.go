package state

import (
	"context"
	"errors"
	"slices"
	"sync"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/statepb"
	"github.com/openvandra/keywire/go/internal/stateshared"
)

// logRead reads a page of a log for peer.
type logRead = func(ctx context.Context, peer keywire.Peer, from uint64, limit, maxBytes int) (LogPage, error)

// peerLog is the source of log for a peer in role, if one serves it, and
// the Access of its registration.
func (s *State) peerLog(role Access, log string) (logRead, Access, error) {
	if !stateshared.ValidName(log, s.limits.MaxName) {
		return nil, 0, badRequest("not a log name")
	}
	reg, ok := longest(s.reg.logs, log)
	if !ok {
		if role == Guests {
			return nil, 0, errForbidden
		}
		return nil, 0, notFound("no log " + log)
	}
	if reg.access&role == 0 {
		return nil, 0, errForbidden
	}
	return func(ctx context.Context, peer keywire.Peer, from uint64, limit, maxBytes int) (LogPage, error) {
		return reg.src.ReadLog(ctx, peer, log, from, limit, maxBytes)
	}, reg.access, nil
}

// logCompressed reports whether log's registration asks for compression.
func (s *State) logCompressed(log string) bool {
	reg, ok := longest(s.reg.logs, log)
	return ok && reg.compress
}

// readLog reads a page and checks it against the LogSource contract.
func (s *State) readLog(ctx context.Context, read logRead, peer keywire.Peer, from uint64, limit int) (LogPage, error) {
	l := s.limits
	page, err := read(ctx, peer, from, limit, l.PageBytes)
	if err != nil {
		return LogPage{}, err
	}
	n := uint64(len(page.Entries))
	if page.Start > page.Head || n > uint64(limit) || n > 0 && (from < page.Start || from+n > page.Head) {
		return LogPage{}, errBadPage
	}
	size := 0
	for i, e := range page.Entries {
		if len(e) > l.MaxValue {
			return LogPage{}, errBadPage
		}
		if size += len(e); i > 0 && size > l.PageBytes {
			return LogPage{}, errBadPage
		}
	}
	return page, nil
}

// serveLog sends entries from the client's offset, then tails the log.
// The entries stay in their source until the stream has room for them;
// its position advances only once a batch is taken for the transport.
func (s *State) serveLog(ctx context.Context, c *keywire.Conn, x *conv, peer keywire.Peer, role Access, req *statepb.SubscribeLog) error {
	name := req.GetLog()
	read, access, err := s.peerLog(role, name)
	if err != nil {
		return err
	}
	x.st.SetWriteCompression(s.logCompressed(name))
	if e := req.GetEpoch(); len(e) != 0 && len(e) != 16 {
		return errInvalid
	}
	g, ctx := s.guard(ctx, c, x.st, peer, KindSubscribeLog, name, func() Access { return access })
	defer g.end()
	ctx, _ = until(ctx, x)
	key := logKey(name)
	// pos is where the stream is: it advances only with a batch taken.
	type pos struct {
		from         uint64
		first, reset bool
		epoch        [16]byte
	}
	p := pos{from: req.GetOffset(), first: true}
	if len(req.GetEpoch()) == 16 {
		p.epoch = [16]byte(req.GetEpoch())
	}
	subscribed := false
	release := noRelease
	defer func() { release() }()
	for {
		at, err := g.wait(ctx)
		if err != nil {
			return refusedOrNil(err)
		}
		release()
		var ch <-chan struct{}
		ch, release = s.wakeKey(key)
		if err := s.stopped(); err != nil {
			return failInternal(err)
		}
		// Read for the peer as the check just passed found it.
		page, err := s.readLog(ctx, read, g.current(), p.from, s.limits.PageEntries)
		if err != nil {
			if ctx.Err() != nil {
				return refusedOrNil(g.why(ctx))
			}
			if f := rejection(err); f != nil {
				return f
			}
			return failInternal(err)
		}
		if !subscribed && s.opts.OnSubscribed != nil {
			s.opts.OnSubscribed(peer, name)
		}
		subscribed = true
		t := req.GetTail()
		resumes := len(req.GetEpoch()) != 0 && p.epoch == page.Epoch && p.from >= page.Start && p.from <= page.Head
		// A tail subscription resuming more than tail entries behind starts
		// over from its tail rather than catch up on what it would not show.
		if p.first && (!resumes || t > 0 && page.Head-p.from > t) {
			p.first, p.reset, p.epoch, p.from = false, true, page.Epoch, page.Start
			if t > 0 && page.Head-page.Start > t {
				p.from = page.Head - t
			}
			continue
		}
		if p.epoch != page.Epoch || p.from < page.Start || p.from > page.Head {
			// Rewritten, or trimmed while the client lagged.
			p.first, p.reset, p.epoch, p.from = false, true, page.Epoch, page.Start
			continue
		}
		// The first batch is sent even when it is empty, so that a client
		// caught up learns so.
		if p.reset || p.first || len(page.Entries) > 0 {
			synced := p.from+uint64(len(page.Entries)) >= page.Head
			b := &statepb.LogBatch{Reset_: p.reset, Epoch: page.Epoch[:], Offset: p.from, Entries: page.Entries, Synced: synced}
			taken, err := g.write(at, func() error { return x.send(&statepb.Envelope{Body: &statepb.Envelope_Log{Log: b}}) })
			if !taken {
				// Dropped by a raise: read again from p once checked.
				continue
			}
			if err != nil {
				return nil
			}
		}
		p.first, p.reset = false, false
		p.from += uint64(len(page.Entries))
		if p.from < page.Head {
			continue
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return refusedOrNil(g.why(ctx))
		}
	}
}

// refusedOrNil is the failure a stream ends with: its refusal, or nothing
// if it ended otherwise.
func refusedOrNil(err error) error {
	var f *failure
	if errors.As(err, &f) {
		return f
	}
	return nil
}

var errStale = &failure{code: "stale", msg: "the log is no longer where the client read it"}

// firstWindow is how many entries a ReadLog page first reads back.
const firstWindow = 64

// serveReadLog answers with up to limit entries just before req's offset,
// in batches, the latest first: each ends where the one before starts and
// holds a page. It ends the stream once it sent them, or found the log's
// start; it sends an empty batch only when there are no entries at all.
func (s *State) serveReadLog(ctx context.Context, c *keywire.Conn, x *conv, peer keywire.Peer, role Access, req *statepb.ReadLog) error {
	name := req.GetLog()
	if len(req.GetEpoch()) != 16 || req.GetLimit() == 0 || req.GetLimit() > uint64(s.limits.PageEntries) {
		return errInvalid
	}
	read, access, err := s.peerLog(role, name)
	if err != nil {
		return err
	}
	x.st.SetWriteCompression(s.logCompressed(name))
	// Each page goes only once checked at the current revisions.
	ctx, err = s.guardRequest(ctx, c, x, peer, KindReadLog, name, access)
	if err != nil {
		return err
	}
	r := logBack{s: s, read: read, peer: peer, epoch: [16]byte(req.GetEpoch())}
	before := req.GetBefore()
	floor := before - min(before, req.GetLimit())
	sent, window := false, uint64(firstWindow)
	for end := before; end > floor || !sent; {
		entries, f, err := r.lastPage(ctx, floor, end, window, sent)
		if err != nil {
			return err
		}
		floor = f
		if len(entries) == 0 && sent {
			return nil
		}
		start := end - uint64(len(entries))
		b := &statepb.LogBatch{Epoch: r.epoch[:], Offset: start, Entries: entries}
		if err := x.send(&statepb.Envelope{Body: &statepb.Envelope_Log{Log: b}}); err != nil {
			return err
		}
		if len(entries) == 0 {
			return nil
		}
		sent, end, window = true, start, 2*uint64(len(entries))
	}
	return nil
}

// logBack reads a log back for one ReadLog.
type logBack struct {
	s     *State
	read  logRead
	peer  keywire.Peer
	epoch [16]byte
}

// lastPage returns the latest entries before end, from floor on, that fit
// a page, and the floor, raised to the log's start if it was trimmed past
// it. It reads back window entries, doubling them while all it read fits,
// so it reads little more than it sends; it holds at most a page and one
// entry besides the page it reads. Past the first page (later), a log
// trimmed past end has nothing more to send rather than being stale.
func (r logBack) lastPage(ctx context.Context, floor, end, window uint64, later bool) ([][]byte, uint64, error) {
	pageBytes := r.s.limits.PageBytes
	for {
		from := end - min(window, end-floor)
		var kept [][]byte
		size, whole, at := 0, true, from
		for at < end {
			page, err := r.s.readLog(ctx, r.read, r.peer, at, int(end-at))
			if err != nil {
				return nil, 0, failInternal(err)
			}
			if page.Epoch != r.epoch || end > page.Head {
				return nil, 0, errStale
			}
			if end < page.Start {
				if later {
					return nil, page.Start, nil
				}
				return nil, 0, errStale
			}
			if at < page.Start {
				at, from, floor = page.Start, page.Start, page.Start
				continue
			}
			if len(page.Entries) == 0 {
				return nil, 0, errStale
			}
			for _, e := range page.Entries {
				kept = append(kept, e)
				size += len(e)
				// Only the latest are kept; earlier ones are let go as soon
				// as they fall out.
				for len(kept) > 1 && size > pageBytes {
					size -= len(kept[0])
					kept[0] = nil
					kept, whole = kept[1:], false
				}
			}
			at += uint64(len(page.Entries))
		}
		if !whole || from == floor {
			return kept, floor, nil
		}
		window *= 2
	}
}

// MemLogsLimits bound a MemLogs: at most Logs logs, each trimmed to its
// last Entries entries and Bytes bytes.
type MemLogsLimits struct{ Logs, Entries, Bytes int }

// MemLogs is a bounded LogSource in memory.
type MemLogs struct {
	l       MemLogsLimits
	changed func(log string)
	epoch   [16]byte

	mu   sync.RWMutex
	logs map[string]*memLog
}

type memLog struct {
	start   uint64
	entries [][]byte
	size    int
}

// NewMemLogs returns empty logs that call changed after each append,
// typically State.LogChanged.
func NewMemLogs(l MemLogsLimits, changed func(log string)) (*MemLogs, error) {
	if l.Logs < 1 || l.Entries < 1 || l.Bytes < 1 {
		return nil, errors.New("keywire: MemLogsLimits are each at least 1")
	}
	if changed == nil {
		changed = func(string) {}
	}
	return &MemLogs{l: l, changed: changed, epoch: randomEpoch(), logs: map[string]*memLog{}}, nil
}

// Append appends entries to log, trimming its oldest past the limits; a
// new log past Logs, or an entry past Bytes, fails ErrFull.
func (m *MemLogs) Append(log string, entries ...[]byte) error {
	m.mu.Lock()
	l := m.logs[log]
	if l == nil {
		if len(m.logs) >= m.l.Logs {
			m.mu.Unlock()
			return ErrFull
		}
		l = &memLog{}
		m.logs[log] = l
	}
	for _, e := range entries {
		if len(e) > m.l.Bytes {
			m.mu.Unlock()
			return ErrFull
		}
	}
	for _, e := range entries {
		l.entries = append(l.entries, slices.Clone(e))
		l.size += len(e)
	}
	over := 0
	for len(l.entries)-over > m.l.Entries || l.size > m.l.Bytes {
		l.size -= len(l.entries[over])
		over++
	}
	if over > 0 {
		clear(l.entries[:over])
		l.entries = l.entries[over:]
		l.start += uint64(over)
	}
	m.mu.Unlock()
	m.changed(log)
	return nil
}

// ReadLog reads log from from, the same for every peer.
func (m *MemLogs) ReadLog(_ context.Context, _ keywire.Peer, log string, from uint64, limit, maxBytes int) (LogPage, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	l := m.logs[log]
	if l == nil {
		l = &memLog{}
	}
	page := LogPage{Epoch: m.epoch, Start: l.start, Head: l.start + uint64(len(l.entries))}
	if from < page.Start || from >= page.Head {
		return page, nil
	}
	size := 0
	for _, e := range l.entries[from-l.start:] {
		if len(page.Entries) == limit || len(page.Entries) > 0 && size+len(e) > maxBytes {
			break
		}
		page.Entries = append(page.Entries, e)
		size += len(e)
	}
	return page, nil
}
