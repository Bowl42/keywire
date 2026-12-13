// Package mux multiplexes reliable, ordered, flow-controlled streams over an
// ordered sequence of records (decrypted Noise messages).
package mux

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Bowl42/keywire/go/observe"
)

// Records is an ordered, reliable record channel. Session calls WriteRecord
// from one goroutine and ReadRecord from another, with a context that never
// ends: it closes the Records when it fails, and Close must end both calls.
// (A context that can end costs the layers below a watch on every call.)
type Records interface {
	// ReadRecord returns the next record; it stays valid until the next call.
	ReadRecord(ctx context.Context) ([]byte, error)
	// WriteRecord sends b. It may use b's spare capacity (at least 16 bytes)
	// and overwrite b, e.g. to encrypt in place, but not keep b once it
	// returns.
	WriteRecord(ctx context.Context, b []byte) error
	Close() error
}

type Config struct {
	Observer     observe.Observer
	ConnID, Peer string
	// OnTerminal records the first terminal cause at its source.
	OnTerminal func(string)

	// Services route the core services; they are installed before the read
	// loop starts. A handler runs on the read loop, outside the session
	// lock, and must hand the stream off without blocking: while it runs no
	// further record is read, so one that waits for the stream's own data
	// waits for what only the read loop can deliver.
	Services [CoreServices]func(*Stream)
	// Extensions, if set, routes the extension services, shared with other
	// sessions; without it every extension service is refused. Its handlers
	// run on the read loop under the same rule as Services.
	Extensions *ExtensionTable
	// Owner is passed to extension handlers.
	Owner             any
	RefuseApplication bool
	// Dialer selects odd stream ids; the other side uses even ones.
	Dialer bool
	// MaxStreams bounds open streams, ours and the peer's together.
	MaxStreams int
	// AcceptBacklog bounds peer-opened streams not yet accepted.
	AcceptBacklog int
	// KeepAlive is the ping interval; the session closes after Timeout
	// without any record from the peer, or, while it carries a stream
	// marked with Keep, after KeptTimeout (Timeout if shorter or zero).
	KeepAlive   time.Duration
	Timeout     time.Duration
	KeptTimeout time.Duration
	// StallTimeout closes the session when a writer waits this long for
	// connection credit: the peer is alive but not reading.
	StallTimeout time.Duration
	// ServiceTimeout enables first-byte service routing when positive.
	ServiceTimeout time.Duration
	// Encodings has streams of service 0 and the extension services carry
	// an encoding byte after the service byte (spec/compression.md): both
	// sides stated the stream encodings feature.
	Encodings bool
	// OnGoAway, if set, runs in its own goroutine when the peer says it
	// opens no more streams; the session has then stopped opening too.
	OnGoAway func()
	// StreamWindow and ConnWindow are the receive windows, from the
	// initial StreamWindow and ConnWindow up to MaxStreamWindow and
	// MaxConnWindow; zero means the initial. The peer starts with the
	// initial credit and the rest arrives with the first credit granted
	// back.
	StreamWindow, ConnWindow uint64
}

var (
	ErrClosed         = errors.New("mux: session closed")
	ErrTimeout        = errors.New("mux: peer timed out")
	ErrTooManyStreams = errors.New("mux: too many streams")
	ErrProtocol       = errors.New("mux: protocol violation")
	ErrStalled        = errors.New("mux: peer stopped reading")
	// ErrGoingAway refuses a stream on a session that has stopped opening
	// them; another session to the peer takes it.
	ErrGoingAway = errors.New("mux: session going away")
	// ErrDrained ends a session once both sides went away and every stream
	// ended: a normal end.
	ErrDrained = errors.New("mux: session drained")
)

type Session struct {
	rec Records
	cfg Config

	mu         sync.Mutex
	openCond   *sync.Cond
	streams    map[uint64]*Stream
	nextID     uint64
	lastPeerID uint64
	err        error
	ping       *ping
	rtt        time.Duration
	// sample is the last round trip measured, and samples how many were.
	sample           time.Duration
	samples          uint64
	missed           uint64
	heartbeats       [heartbeatSlots]heartbeat
	rxBytes, txBytes atomic.Uint64

	// Send side: credit for reservations, and streams with output to frame.
	connSend uint64
	ready    queue[*Stream]
	ctrl     control
	// stall fires ErrStalled unless connection credit arrives first; it runs
	// apart from the writer, which may itself be stuck writing to the peer.
	stall    *time.Timer
	stallGen uint64

	// Receive side: credit the peer still has, consumed bytes not yet
	// granted back, and the window the peer has been granted so far.
	connRecv   uint64
	connCredit uint64
	connLimit  uint64

	pendingServices int
	// kept counts the open streams marked with Keep.
	kept       int
	rosterOnly bool
	dispatch   []serviceDispatch

	accept chan *Stream
	done   chan struct{}
	// goAway stops opening streams; goAwayQueued once GOAWAY is in a
	// record, behind every OPEN, and goAwayWritten once that record is
	// written; peerGoAway once the peer's arrived.
	goAway, goAwayQueued, goAwayWritten, peerGoAway bool
	// ending once a drained session confirms its end: its PING goes out
	// after everything else, and the PONG to it closes the session.
	ending, endQueued bool
	endPing           [8]byte
	// writer is writerIdle, writerBusy, or writerAgain when output came
	// while busy. A goroutine writes only while there is output: an idle
	// session holds none.
	writer atomic.Int32
	// write is writeLoop, made once: a go statement on a method value
	// allocates each time.
	write func()
	// keepAlive pings the peer and checks its silence.
	keepAlive *time.Timer
	// afterClose runs, each in its own goroutine, once the session closes.
	afterClose []func()
	lastRecv   atomic.Int64
}

// control holds frames the read loop queues without blocking. All of it is
// bounded: one window update per stream, one reset per stream, and at most
// maxPendingPongs pongs.
type control struct {
	windows map[uint64]uint64
	resets  []frame
	// pongs holds the payloads of the PINGs not yet answered, oldest first.
	pongs [maxPendingPongs][8]byte
	pongN int
}

// maxPendingPongs is the number of heartbeat slots: a peer of this
// implementation tracks no more PINGs than that.
const maxPendingPongs = heartbeatSlots

// New makes a session and starts it.
func New(rec Records, cfg Config) *Session {
	s := Prepare(rec, cfg)
	s.Start()
	return s
}

// Prepare makes a session that reads nothing until Start: no handler sees
// its Owner before the Owner holds the session.
func Prepare(rec Records, cfg Config) *Session {
	s := &Session{
		rec:       rec,
		cfg:       cfg,
		streams:   map[uint64]*Stream{},
		nextID:    2,
		connSend:  ConnWindow,
		connRecv:  ConnWindow,
		connLimit: ConnWindow,
		ctrl:      control{windows: map[uint64]uint64{}},
		accept:    make(chan *Stream, cfg.AcceptBacklog),
		done:      make(chan struct{}),
	}
	s.openCond = sync.NewCond(&s.mu)
	s.cfg.StreamWindow = max(cfg.StreamWindow, StreamWindow)
	s.cfg.ConnWindow = max(cfg.ConnWindow, ConnWindow)
	if s.cfg.StreamWindow > MaxStreamWindow || s.cfg.ConnWindow > MaxConnWindow {
		panic("mux: window beyond maximum")
	}
	if cfg.Dialer {
		s.nextID = 1
	}
	s.write = s.writeLoop
	s.lastRecv.Store(time.Now().UnixNano())
	s.mu.Lock()
	s.queuePingLocked()
	s.keepAlive = time.AfterFunc(s.cfg.KeepAlive, s.keepAliveTick)
	s.mu.Unlock()
	return s
}

// Start starts reading a session Prepare made. It is called once.
func (s *Session) Start() { go s.readLoop() }

// StreamCount returns the number of streams still held by this session.
func (s *Session) StreamCount() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.streams) }

// KeptCount is the number of open streams marked with Keep.
func (s *Session) KeptCount() int { s.mu.Lock(); defer s.mu.Unlock(); return s.kept }

// Overdue reports a session the peer has been silent on for longer than
// Timeout, kept open only by its streams marked with Keep: it should take
// no new stream, while those it carries wait for the path to come back.
func (s *Session) Overdue() bool {
	if s.Silence() <= s.cfg.Timeout {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err == nil && s.kept > 0
}

// keptTimeout is how long a session carrying a stream marked with Keep
// may hear nothing from the peer.
func (s *Session) keptTimeout() time.Duration {
	return max(s.cfg.Timeout, s.cfg.KeptTimeout)
}

func (s *Session) Done() <-chan struct{} { return s.done }

// Err reports why the session closed.
func (s *Session) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

func (s *Session) Close() { s.fail(ErrClosed) }

// AfterClose arranges for f to run in its own goroutine once the session
// closes, at once if it has: waiting for Done would hold a goroutine all
// the session's life. Each caller registers a fixed number of functions.
func (s *Session) AfterClose(f func()) {
	s.mu.Lock()
	if s.err == nil {
		s.afterClose = append(s.afterClose, f)
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	go f()
}

func (s *Session) OpenStream(ctx context.Context) (*Stream, error) {
	return s.openStream(ctx, nil, EncodingNone)
}

// OpenServiceStream opens a stream of service; one of service 0 or an
// extension service has encoding 0 (none) on a session with Encodings.
func (s *Session) OpenServiceStream(ctx context.Context, service byte) (*Stream, error) {
	return s.OpenEncodedStream(ctx, service, EncodingNone)
}

// Stream encodings (spec/compression.md).
const (
	EncodingNone    byte = 0
	EncodingDeflate byte = 1
)

// carriesEncoding reports whether streams of service have an encoding
// byte on a session with Encodings.
func carriesEncoding(service byte) bool { return service == 0 || service >= CoreServices }

// OpenEncodedStream opens a stream of service with encoding, where the
// session has Encodings and the service carries an encoding byte; any
// other stream has none, and Encoding reports EncodingNone.
func (s *Session) OpenEncodedStream(ctx context.Context, service, encoding byte) (*Stream, error) {
	if !s.cfg.Encodings || !carriesEncoding(service) {
		return s.openStream(ctx, []byte{service}, EncodingNone)
	}
	return s.openStream(ctx, []byte{service, encoding}, encoding)
}

func (s *Session) openStream(ctx context.Context, prefix []byte, encoding byte) (*Stream, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	if s.goAway {
		return nil, ErrGoingAway
	}
	if len(s.streams) >= s.cfg.MaxStreams {
		if s.cfg.Observer != nil {
			s.limitObserved("MaxStreams")
		}
		return nil, ErrTooManyStreams
	}
	need := uint64(len(prefix))
	if need > 0 && s.connSend < need {
		stop := context.AfterFunc(ctx, func() {
			s.mu.Lock()
			s.openCond.Broadcast()
			s.mu.Unlock()
		})
		defer stop()
		for s.connSend < need && s.err == nil && !s.goAway && ctx.Err() == nil {
			s.armStallLocked()
			s.openCond.Wait()
		}
	}
	if len(prefix) > 0 && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if s.err != nil {
		return nil, s.err
	}
	if s.goAway {
		return nil, ErrGoingAway
	}
	if len(s.streams) >= s.cfg.MaxStreams {
		if s.cfg.Observer != nil {
			s.limitObserved("MaxStreams")
		}
		return nil, ErrTooManyStreams
	}
	st := newStream(s, s.nextID)
	s.nextID += 2
	s.streams[st.id] = st
	if s.cfg.Observer != nil {
		if len(prefix) > 0 {
			st.service, st.gotService = prefix[0], true
		}
		st.beginObserved("local")
	}
	st.needOpen = true
	st.encoding = encoding
	st.out.Write(prefix)
	st.sendWindow -= uint64(len(prefix))
	s.connSend -= uint64(len(prefix))
	s.markReadyLocked(st)
	return st, nil
}

func (s *Session) AcceptStream(ctx context.Context) (*Stream, error) {
	select {
	case st := <-s.accept:
		return st, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.done:
		return nil, s.Err()
	}
}

func (s *Session) fail(err error) {
	s.mu.Lock()
	if s.err != nil {
		s.mu.Unlock()
		return
	}
	if s.cfg.OnTerminal != nil {
		reason := "transport"
		switch {
		case errors.Is(err, ErrClosed):
			reason = "closed"
		case errors.Is(err, ErrDrained):
			reason = "drained"
		case errors.Is(err, ErrTimeout):
			reason = "idle"
		case errors.Is(err, ErrStalled):
			reason = "stalled"
		case errors.Is(err, ErrProtocol):
			reason = "protocol"
		case errors.Is(err, io.EOF):
			reason = "remote_closed"
		}
		s.cfg.OnTerminal(reason)
	}
	// Once this side went away and its streams all ended, nothing of its
	// own is lost however the path ends: a drained peer closes it as soon
	// as it has everything, perhaps before this side read the peer's
	// GOAWAY. A protocol violation still counts as one.
	if s.goAwayWritten && len(s.streams) == 0 && !errors.Is(err, ErrProtocol) {
		err = ErrDrained
	}
	s.err = err

	s.openCond.Broadcast()
	for _, st := range s.streams {
		if s.cfg.Observer != nil {
			st.endObserved("conn_ended")
		}
		if f := st.onEnd; f != nil {
			st.onEnd = nil
			go f()
		}
		st.finishServiceLocked()
		if st.err == nil {
			st.err = err
		}
		st.cond.Broadcast()
	}
	after := s.afterClose
	s.afterClose = nil
	s.keepAlive.Stop()
	s.mu.Unlock()
	close(s.done)
	_ = s.rec.Close()
	for _, f := range after {
		go f()
	}
}

const (
	writerIdle = iota
	writerBusy
	writerAgain
)

// wakeWriter has output written: by a new writer if none is running,
// otherwise by the running one before it stops.
func (s *Session) wakeWriter() {
	for {
		switch s.writer.Load() {
		case writerIdle:
			if s.writer.CompareAndSwap(writerIdle, writerBusy) {
				go s.write()
				return
			}
		case writerBusy:
			if s.writer.CompareAndSwap(writerBusy, writerAgain) {
				return
			}
		default:
			return
		}
	}
}

func (s *Session) markReadyLocked(st *Stream) {
	if !st.queued {
		st.queued = true
		s.ready.Push(st)
		s.wakeWriter()
	}
}

func (s *Session) armStallLocked() {
	if s.stall != nil {
		return
	}
	gen := s.stallGen
	s.stall = time.AfterFunc(s.cfg.StallTimeout, func() {
		s.mu.Lock()
		stalled := s.stallGen == gen && s.stall != nil
		// A peer that sent nothing all along has not stopped reading: its
		// path is silent. Carrying a stream marked with Keep, the session
		// is the idle rule's to end, at KeptTimeout; the stall is judged
		// again once the peer is heard.
		if stalled && s.kept > 0 && s.err == nil && s.Silence() >= s.cfg.StallTimeout {
			s.stall = nil
			s.stallGen++
			s.armStallLocked()
			stalled = false
		}
		s.mu.Unlock()
		if stalled {
			s.fail(ErrStalled)
		}
	})
}

// addConnSendLocked returns connection credit and wakes waiting writers.
func (s *Session) addConnSendLocked(n uint64) {
	s.connSend += n
	if s.stall != nil {
		s.stall.Stop()
		s.stall = nil
		s.stallGen++
	}
	s.broadcastLocked()
}

// broadcastLocked wakes every stream, e.g. when connection credit returns.
func (s *Session) broadcastLocked() {
	s.openCond.Broadcast()
	for _, st := range s.streams {
		st.cond.Broadcast()
	}
}

// writeLoop writes until no output is left. After the session fails it
// leaves the writer busy, so that none starts again.
func (s *Session) writeLoop() {
	for {
		select {
		case <-s.done:
			return
		default:
		}
		if err := s.writeRecords(); err != nil {
			s.fail(err)
			return
		}
		// Everything is written: a drained session asks the peer, behind
		// it all, to confirm it has read it, then ends.
		if s.drained() {
			continue
		}
		if s.writer.CompareAndSwap(writerBusy, writerIdle) {
			return
		}
		s.writer.Store(writerBusy)
	}
}

// keepAliveTick fails a session silent for longer than the timeout, the
// longer KeptTimeout while it carries a stream marked with Keep, and
// otherwise pings the peer.
func (s *Session) keepAliveTick() {
	silence := s.Silence()
	s.mu.Lock()
	timeout := s.cfg.Timeout
	if s.kept > 0 {
		timeout = s.keptTimeout()
	}
	if silence > timeout {
		s.mu.Unlock()
		s.fail(ErrTimeout)
		return
	}
	defer s.mu.Unlock()
	if s.err != nil {
		return
	}
	s.queuePingLocked()
	s.keepAlive.Reset(s.cfg.KeepAlive)
}

// recordBufs are record buffers, lent to sessions while they write.
var recordBufs = sync.Pool{New: func() any { return new([MaxRecord + recordOverhead]byte) }}

// writeRecords writes records until nothing is left to send, in a buffer
// borrowed for the while: an idle session holds none.
func (s *Session) writeRecords() error {
	var buf *[MaxRecord + recordOverhead]byte
	defer func() {
		if buf != nil {
			recordBufs.Put(buf)
		}
	}()
	for {
		if buf == nil {
			buf = recordBufs.Get().(*[MaxRecord + recordOverhead]byte)
		}
		s.mu.Lock()
		rec := s.fillRecordLocked(buf[:0])
		// Records go out in order: once this one is written, so is a GOAWAY
		// in it or before it.
		goAway := s.goAwayQueued && !s.goAwayWritten
		s.mu.Unlock()
		if len(rec) == 0 {
			return nil
		}
		if err := s.rec.WriteRecord(context.Background(), rec); err != nil {
			return err
		}
		s.txBytes.Add(uint64(len(rec)))
		if goAway {
			s.mu.Lock()
			s.goAwayWritten = true
			s.mu.Unlock()
		}
	}
}

// fillRecordLocked packs pending control frames, then stream output in
// round-robin turns of at most quantum bytes, into one record.
func (s *Session) fillRecordLocked(b []byte) []byte {
	room := func() int { return MaxRecord - len(b) }
	if s.ping != nil && s.ping.queued {
		s.ping.sent = time.Now()
		s.trackHeartbeatLocked(s.ping)
		s.ping.queued = false
		b = appendFrame(b, frame{typ: framePing, data: s.ping.payload[:]})
	}
	sent := 0
	for sent < s.ctrl.pongN && room() >= 1+1+8 {
		b = appendFrame(b, frame{typ: framePong, data: s.ctrl.pongs[sent][:]})
		sent++
	}
	s.ctrl.pongN = copy(s.ctrl.pongs[:], s.ctrl.pongs[sent:s.ctrl.pongN])
	for len(s.ctrl.resets) > 0 && room() >= maxControl {
		b = appendFrame(b, s.ctrl.resets[0])
		s.ctrl.resets = s.ctrl.resets[1:]
	}
	if len(s.ctrl.resets) == 0 {
		s.ctrl.resets = nil
	}
	for id, n := range s.ctrl.windows {
		if room() < maxControl {
			break
		}
		b = appendFrame(b, frame{typ: frameWindow, stream: id, n: n})
		delete(s.ctrl.windows, id)
	}

	for s.ready.Len() > 0 && room() > dataHeader {
		st := s.ready.Pop()
		st.queued = false
		if st.removed {
			continue
		}
		if st.needOpen {
			b = appendFrame(b, frame{typ: frameOpen, stream: st.id})
			st.needOpen = false
		}
		for sent := 0; st.out.Len() > 0 && sent < quantum && room() > dataHeader; {
			p := st.out.Peek(min(quantum-sent, room()-dataHeader))
			b = appendFrame(b, frame{typ: frameData, stream: st.id, data: p})
			st.out.Discard(len(p))
			if s.cfg.Observer != nil {
				st.bytesOut += int64(len(p))
			}
			sent += len(p)
		}
		if st.out.Len() == 0 && st.closeWrite && !st.finWritten {
			if room() < maxControl {
				s.markReadyLocked(st)
				break
			}
			b = appendFrame(b, frame{typ: frameClose, stream: st.id})
			st.finWritten = true
			st.maybeRemoveLocked()
		}
		if st.out.Len() > 0 {
			s.markReadyLocked(st)
		}
	}
	// GOAWAY follows every OPEN this side sent: the peer takes each stream
	// opened before it.
	if s.goAway && !s.goAwayQueued && room() >= 2 && !s.unopenedLocked() {
		b = appendFrame(b, frame{typ: frameGoAway})
		s.goAwayQueued = true
	}
	if s.endQueued && room() >= 1+1+8 {
		b = appendFrame(b, frame{typ: framePing, data: s.endPing[:]})
		s.endQueued = false
	}
	return b
}

// unopenedLocked reports whether a stream's OPEN is still to be written.
func (s *Session) unopenedLocked() bool {
	for _, st := range s.streams {
		if st.needOpen {
			return true
		}
	}
	return false
}

// GoAway stops opening streams on the session and tells the peer to stop
// too. Streams already open carry on; the session ends with ErrDrained
// once both sides have gone away and every stream has ended.
func (s *Session) GoAway() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.goAwayLocked()
}

func (s *Session) goAwayLocked() {
	if s.goAway || s.err != nil {
		return
	}
	s.goAway = true
	s.openCond.Broadcast()
	s.wakeWriter()
}

// GoingAway reports whether the session has stopped opening streams.
func (s *Session) GoingAway() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.goAway
}

// drained reports, once, whether the session has nothing left to carry:
// both sides went away, every stream ended, and its GOAWAY was written. It
// then queues the PING whose PONG ends the session: written after all the
// rest, its PONG shows the peer has read it all. Closing sooner could cost
// the peer the last of it, as a socket closed with data still arriving may
// be reset.
func (s *Session) drained() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil || s.ending || !s.goAwayWritten || !s.peerGoAway || len(s.streams) != 0 {
		return false
	}
	s.ending = true
	_, _ = rand.Read(s.endPing[:])
	s.endQueued = true
	return true
}

func (s *Session) readLoop() {
	for {
		b, err := s.rec.ReadRecord(context.Background())
		if err != nil {
			s.fail(err)
			return
		}
		s.lastRecv.Store(time.Now().UnixNano())
		s.rxBytes.Add(uint64(len(b)))
		if err := s.handleRecord(b); err != nil {
			s.fail(fmt.Errorf("%w: %v", ErrProtocol, err))
			return
		}
	}
}

func (s *Session) handleRecord(b []byte) error {
	if len(b) == 0 || len(b) > MaxRecord {
		return errMalformed
	}
	s.mu.Lock()
	defer func() {
		dispatch := s.dispatch
		s.dispatch = nil
		s.mu.Unlock()
		for _, d := range dispatch {
			if d.extension != nil {
				d.extension(s.cfg.Owner, d.stream)
			} else {
				d.handler(d.stream)
			}
		}
	}()
	// A record read as the session failed opens nothing: fail has told the
	// streams it had, and would never tell one made now.
	if s.err != nil {
		return s.err
	}
	for len(b) > 0 {
		f, rest, err := parseFrame(b)
		if err != nil {
			return err
		}
		if err := s.handleLocked(f); err != nil {
			return err
		}
		b = rest
	}
	return nil
}

func (s *Session) handleLocked(f frame) error {
	switch f.typ {
	case framePing:
		// A reply is kept for every PING until written. A PING past the
		// bound is more than the sender tracks: keep the newest, which is
		// the sender's current ping, and drop the oldest.
		if s.ctrl.pongN == maxPendingPongs {
			s.ctrl.pongN = copy(s.ctrl.pongs[:], s.ctrl.pongs[1:])
		}
		copy(s.ctrl.pongs[s.ctrl.pongN][:], f.data)
		s.ctrl.pongN++
		s.wakeWriter()
		return nil
	case framePong:
		s.receivePongLocked(f.data)
		return nil
	case frameGoAway:
		if s.peerGoAway {
			return errors.New("duplicate goaway")
		}
		s.peerGoAway = true
		s.goAwayLocked()
		// It may be the last thing the session waited for.
		s.wakeWriter()
		if f := s.cfg.OnGoAway; f != nil {
			go f()
		}
		return nil
	case frameOpen:
		return s.handleOpenLocked(f.stream)
	case frameWindow:
		if f.stream == 0 {
			if f.n > MaxConnWindow-s.connSend {
				return errors.New("connection window beyond maximum")
			}
			s.addConnSendLocked(f.n)
			return nil
		}
	case frameData:
		if uint64(len(f.data)) > s.connRecv {
			return errors.New("data beyond connection window")
		}
		s.connRecv -= uint64(len(f.data))
	}

	st := s.streams[f.stream]
	if st == nil {
		if !s.wasUsedLocked(f.stream) {
			return errors.New("frame for unknown stream")
		}
		// In flight when the stream ended: return its connection credit.
		if f.typ == frameData {
			s.creditConnLocked(uint64(len(f.data)))
		}
		return nil
	}
	switch f.typ {
	case frameData:
		if st.recvFin {
			return errors.New("data after close")
		}
		if uint64(len(f.data)) > st.recvWindow {
			return errors.New("data beyond stream window")
		}
		st.recvWindow -= uint64(len(f.data))
		if s.cfg.Observer != nil {
			st.bytesIn += int64(len(f.data))
		}
		if st.serviceTimer != nil && len(f.data) > 0 {
			// The service byte, then on a session with Encodings the
			// encoding byte, perhaps in a later frame: the stream is
			// routed once it has both.
			data := f.data
			if !st.gotService {
				st.service, st.gotService = data[0], true
				if s.cfg.Observer != nil {
					st.eventObserved("keywire.stream.service", nil)
				}
				data = data[1:]
				st.credit++
				s.creditConnLocked(1)
			}
			if s.cfg.Encodings && carriesEncoding(st.service) {
				if len(data) == 0 {
					return nil
				}
				if data[0] > EncodingDeflate {
					return errors.New("unknown stream encoding")
				}
				st.encoding = data[0]
				data = data[1:]
				st.credit++
				s.creditConnLocked(1)
			}
			st.finishServiceLocked()
			st.recv.Write(data)
			s.routeServiceLocked(st, st.service)
		} else if st.closed {
			// Close gave up reading: drop the data, returning its credit.
			st.consumedLocked(uint64(len(f.data)))
		} else {
			st.recv.Write(f.data)
		}
	case frameWindow:
		if f.n > MaxStreamWindow-st.sendWindow {
			return errors.New("stream window beyond maximum")
		}
		st.sendWindow += f.n
	case frameClose:
		if st.serviceTimer != nil {
			st.refuseLocked()
			return nil
		}
		if st.recvFin {
			return errors.New("duplicate close")
		}
		st.recvFin = true
		st.maybeRemoveLocked()
	case frameReset:
		st.err = &ResetError{Code: f.n, Remote: true}
		st.discardLocked()
	}
	st.cond.Broadcast()
	return nil
}

func (s *Session) handleOpenLocked(id uint64) error {
	if s.peerGoAway {
		return errors.New("open after goaway")
	}
	if id%2 == s.nextID%2 || id <= s.lastPeerID {
		return errors.New("bad stream id")
	}
	s.lastPeerID = id
	// A peer that keeps opening while refusals pile up is flooding us.
	if len(s.ctrl.resets) >= s.cfg.MaxStreams {
		return errors.New("too many refused streams")
	}
	if len(s.streams) >= s.cfg.MaxStreams || len(s.accept)+s.pendingServices >= cap(s.accept) {
		if s.cfg.Observer != nil {
			limit := "AcceptBacklog"
			if len(s.streams) >= s.cfg.MaxStreams {
				limit = "MaxStreams"
			}
			s.limitObserved(limit)
		}
		s.queueResetLocked(id, CodeRefused)
		return nil
	}
	st := newStream(s, id)
	s.streams[id] = st
	if s.cfg.Observer != nil {
		st.beginObserved("remote")
	}
	if s.cfg.ServiceTimeout > 0 {
		s.pendingServices++
		st.serviceTimer = time.AfterFunc(s.cfg.ServiceTimeout, func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if st.serviceTimer != nil {
				st.refuseLocked()
			}
		})
	} else {
		s.accept <- st
	}
	return nil
}

// wasUsedLocked reports whether id belonged to a stream that has ended.
func (s *Session) wasUsedLocked(id uint64) bool {
	if id%2 == s.nextID%2 {
		return id < s.nextID
	}
	return id <= s.lastPeerID
}

func (s *Session) queueResetLocked(id, code uint64) {
	s.ctrl.resets = append(s.ctrl.resets, frame{typ: frameReset, stream: id, n: code})
	delete(s.ctrl.windows, id)
	s.wakeWriter()
}

func (s *Session) queueWindowLocked(id, n uint64) {
	s.ctrl.windows[id] += n
	s.wakeWriter()
}

// creditConnLocked returns consumed or discarded bytes to the peer's
// connection window, in batches.
func (s *Session) creditConnLocked(n uint64) {
	s.connCredit += n
	if s.connCredit >= grantBatch(s.connLimit) {
		grant := widen(s.connCredit, &s.connLimit, s.cfg.ConnWindow)
		s.queueWindowLocked(0, grant)
		s.connRecv += grant
		s.connCredit = 0
	}
}

// widen returns the credit to grant for consumed bytes: those, and once,
// the rest of a window wider than the initial one.
func widen(consumed uint64, limit *uint64, window uint64) uint64 {
	grant := consumed + window - *limit
	*limit = window
	return grant
}

// grantBatch is how much consumed credit accumulates before it is granted
// back. Small enough that the sender rarely stalls waiting for it, large
// enough that small reads do not each cost a frame.
func grantBatch(window uint64) uint64 { return window / 8 }
