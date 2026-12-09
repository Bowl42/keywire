package mux

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

var (
	ErrWriteClosed = errors.New("mux: write side closed")
	// ErrStreamClosed is Read's error once Close has given up reading.
	ErrStreamClosed = errors.New("mux: stream closed")
)

type ResetError struct {
	Code   uint64
	Remote bool
}

func (e *ResetError) Error() string {
	side := "local"
	if e.Remote {
		side = "remote"
	}
	return fmt.Sprintf("mux: stream reset by %s side (code %d)", side, e.Code)
}

// Stream is a reliable, ordered byte stream. Write returns once the data is
// buffered within the flow-control windows, like a socket; errors from the
// connection surface on later calls. Read and Write may run concurrently;
// concurrent Writes are serialized. Deadlines work as net.Conn's do.
type Stream struct {
	observed          *streamObservation
	bytesIn, bytesOut int64

	id   uint64
	s    *Session
	cond *sync.Cond

	writeMu sync.Mutex

	// Guarded by s.mu.
	needOpen   bool
	out        buffer
	sendWindow uint64
	closeWrite bool
	finWritten bool
	queued     bool

	recv       buffer
	recvWindow uint64
	recvLimit  uint64
	credit     uint64
	recvFin    bool
	// closed gives up reading: data that comes is dropped and its credit
	// returned, until the peer closes.
	closed bool

	readDeadline, writeDeadline time.Time
	readTimer, writeTimer       *time.Timer

	serviceTimer *time.Timer
	// service and gotService hold the service byte of a peer's stream
	// while its encoding byte is awaited.
	service    byte
	gotService bool
	// encoding is the stream's encoding (EncodingNone without one).
	encoding byte
	// reserved is the credit Reserve took for the next WriteReserved.
	reserved uint64
	// onEnd runs once the stream has ended, in a goroutine of its own.
	onEnd func()

	// kept marks a stream a liveness probe must not cut (Keep).
	kept bool

	removed bool
	err     error
}

// Keep marks the stream as one whose loss matters: it carries what the
// application wrote, or a whole connection. A session with such a stream
// open outlives a missed Probe, and a stall while the peer is silent; it
// ends for silence only after KeptTimeout.
func (st *Stream) Keep() {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if !st.kept && !st.removed && s.err == nil {
		st.kept = true
		s.kept++
	}
}

func newStream(s *Session, id uint64) *Stream {
	return &Stream{id: id, s: s, cond: sync.NewCond(&s.mu), recvWindow: StreamWindow, recvLimit: StreamWindow, sendWindow: StreamWindow}
}

func (st *Stream) ID() uint64 { return st.id }

// Encoding is the stream's encoding byte, EncodingNone where it has none.
// On a peer's stream it is known once the stream is routed.
func (st *Stream) Encoding() byte { return st.encoding }

// Reserve waits until n bytes of credit are free, stream and connection,
// and takes them for the next WriteReserved, so that what it writes is
// buffered whole or not at all; it reports whether it had to wait. Past
// the write deadline it takes nothing, unless patient: a caller that took
// the data in already, and applies the deadline to its own writes, waits
// for credit whatever the deadline. A stream written with Reserve is
// written with nothing else.
func (st *Stream) Reserve(n int, patient bool) (bool, error) {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	var waitStart time.Time
	if s.cfg.Observer != nil {
		defer st.finishCreditObserved(&waitStart)
	}
	want := uint64(n)
	waited := false
	for (st.sendWindow < want || s.connSend < want) && st.err == nil && !st.closeWrite {
		if !patient && expired(st.writeDeadline) {
			return waited, os.ErrDeadlineExceeded
		}
		if s.connSend < want {
			s.armStallLocked()
		}
		waited = true
		if s.cfg.Observer != nil {
			st.beginCreditObserved(&waitStart)
			st.cond.Wait()
		} else {
			st.cond.Wait()
		}
	}
	if s.cfg.Observer != nil {
		st.finishCreditObserved(&waitStart)
	}
	if st.err != nil {
		return waited, st.err
	}
	if st.closeWrite {
		return waited, ErrWriteClosed
	}
	if !patient && expired(st.writeDeadline) {
		return waited, os.ErrDeadlineExceeded
	}
	st.sendWindow -= want
	s.connSend -= want
	st.reserved = want
	return waited, nil
}

// WriteReserved buffers p, at most the n bytes Reserve took, and gives
// back the credit it did not use.
func (st *Stream) WriteReserved(p []byte, n int) error {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if uint64(n) != st.reserved || len(p) > n {
		panic("mux: write beyond the reservation")
	}
	st.reserved = 0
	if st.err != nil {
		// The stream is gone: only the connection credit counts.
		s.addConnSendLocked(uint64(n))
		return st.err
	}
	if st.closeWrite {
		st.sendWindow += uint64(n)
		s.addConnSendLocked(uint64(n))
		return ErrWriteClosed
	}
	if len(p) > 0 {
		st.out.Write(p)
		s.markReadyLocked(st)
	}
	if rest := uint64(n - len(p)); rest > 0 {
		st.sendWindow += rest
		s.addConnSendLocked(rest)
	}
	return nil
}

func (st *Stream) Read(p []byte) (int, error) {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	for st.recv.Len() == 0 && !st.recvFin && st.err == nil && !st.closed {
		if expired(st.readDeadline) {
			return 0, os.ErrDeadlineExceeded
		}
		st.cond.Wait()
	}
	if st.err != nil {
		return 0, st.err
	}
	if st.closed {
		return 0, ErrStreamClosed
	}
	if st.recv.Len() == 0 {
		return 0, io.EOF
	}
	if expired(st.readDeadline) {
		return 0, os.ErrDeadlineExceeded
	}
	n := st.recv.Read(p)
	st.consumedLocked(uint64(n))
	return n, nil
}

// consumedLocked returns the credit of n bytes read or dropped.
func (st *Stream) consumedLocked(n uint64) {
	s := st.s
	s.creditConnLocked(n)
	st.credit += n
	if st.credit >= grantBatch(st.recvLimit) && !st.recvFin && !st.removed {
		grant := widen(st.credit, &st.recvLimit, s.cfg.StreamWindow)
		s.queueWindowLocked(st.id, grant)
		st.recvWindow += grant
		st.credit = 0
	}
}

func (st *Stream) Write(p []byte) (int, error) {
	st.writeMu.Lock()
	defer st.writeMu.Unlock()
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	var waitStart time.Time
	if s.cfg.Observer != nil {
		defer st.finishCreditObserved(&waitStart)
	}
	written := 0
	for len(p) > 0 {
		for (st.sendWindow == 0 || s.connSend == 0) && st.err == nil && !st.closeWrite {
			if expired(st.writeDeadline) {
				return written, os.ErrDeadlineExceeded
			}
			if s.connSend == 0 {
				s.armStallLocked()
			}
			if s.cfg.Observer != nil {
				st.beginCreditObserved(&waitStart)
				st.cond.Wait()
			} else {
				st.cond.Wait()
			}
		}
		if s.cfg.Observer != nil {
			st.finishCreditObserved(&waitStart)
		}
		if st.err != nil {
			return written, st.err
		}
		if st.closeWrite {
			return written, ErrWriteClosed
		}
		if expired(st.writeDeadline) {
			return written, os.ErrDeadlineExceeded
		}
		n := min(uint64(len(p)), st.sendWindow, s.connSend)
		st.sendWindow -= n
		s.connSend -= n
		st.out.Write(p[:n])
		s.markReadyLocked(st)
		written += int(n)
		p = p[n:]
	}
	return written, nil
}

// CloseWrite tells the peer no more data follows, after buffered data;
// reading continues. A Write waiting for credit returns ErrWriteClosed,
// having written what it could.
func (st *Stream) CloseWrite() error {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	return st.closeWriteLocked()
}

func (st *Stream) closeWriteLocked() error {
	if st.err != nil {
		return st.err
	}
	if !st.closeWrite {
		st.closeWrite = true
		st.s.markReadyLocked(st)
		st.cond.Broadcast()
	}
	return nil
}

// Close ends the stream gracefully: what was written still reaches the
// peer, followed by the end of the stream, while data from the peer is
// dropped until it closes too. It does not wait. Reset ends a stream at
// once instead, discarding what was not yet sent.
func (st *Stream) Close() error {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := st.closeWriteLocked(); err != nil {
		return err
	}
	if !st.closed {
		st.closed = true
		if n := uint64(st.recv.Len()); n > 0 {
			st.recv.Reset()
			st.consumedLocked(n)
		}
	}
	return nil
}

// Failed reports whether the stream ended with an error: reset either
// way, or its session gone.
func (st *Stream) Failed() bool {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	return st.err != nil
}

// Drained reports whether the peer closed and everything it sent was
// read: nothing more will come.
func (st *Stream) Drained() bool {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	return st.recvFin && st.recv.Len() == 0
}

// WriteErr is the error a write would meet now: the stream's, once it
// failed or was reset, ErrWriteClosed once its write side closed, else nil.
func (st *Stream) WriteErr() error {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.err != nil {
		return st.err
	}
	if st.closeWrite {
		return ErrWriteClosed
	}
	return nil
}

// CloseRead gives up reading, as Close does, leaving the write side open:
// data from the peer is dropped until it closes.
func (st *Stream) CloseRead() {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.err == nil && !st.closed {
		st.closed = true
		if n := uint64(st.recv.Len()); n > 0 {
			st.recv.Reset()
			st.consumedLocked(n)
		}
		st.cond.Broadcast()
	}
}

// SetDeadline sets both the read and write deadlines.
func (st *Stream) SetDeadline(t time.Time) error {
	_ = st.SetReadDeadline(t)
	return st.SetWriteDeadline(t)
}

// SetReadDeadline makes Read return os.ErrDeadlineExceeded from t on; zero
// means none.
func (st *Stream) SetReadDeadline(t time.Time) error {
	st.setDeadline(&st.readDeadline, &st.readTimer, t)
	return nil
}

// SetWriteDeadline makes Write return os.ErrDeadlineExceeded from t on,
// having written what it could; zero means none.
func (st *Stream) SetWriteDeadline(t time.Time) error {
	st.setDeadline(&st.writeDeadline, &st.writeTimer, t)
	return nil
}

func (st *Stream) setDeadline(deadline *time.Time, timer **time.Timer, t time.Time) {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	*deadline = t
	if *timer != nil {
		(*timer).Stop()
		*timer = nil
	}
	if d := time.Until(t); !t.IsZero() && d > 0 {
		*timer = time.AfterFunc(d, func() {
			s.mu.Lock()
			st.cond.Broadcast()
			s.mu.Unlock()
		})
	}
	// Waiters see a deadline already past, or a later one, at once.
	st.cond.Broadcast()
}

func expired(t time.Time) bool { return !t.IsZero() && !time.Now().Before(t) }

// Reset aborts both directions and discards buffered data. code is at
// most MaxVarint.
func (st *Stream) Reset(code uint64) {
	if code > MaxVarint {
		panic("mux: reset code beyond MaxVarint")
	}
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.err != nil || st.removed {
		return
	}
	st.err = &ResetError{Code: code}
	// A stream whose open was never written is unknown to the peer, and a
	// reset for it would be a protocol violation.
	unsent := st.needOpen
	st.discardLocked()
	if !unsent {
		s.queueResetLocked(st.id, code)
	}
	st.cond.Broadcast()
}

// discardLocked removes the stream and returns the credit its buffers held:
// unsent output was never counted by the peer, unread input was.
func (st *Stream) discardLocked() {
	s := st.s
	if n := uint64(st.out.Len()); n > 0 {
		st.out.Reset()
		s.addConnSendLocked(n)
	}
	if n := uint64(st.recv.Len()); n > 0 {
		s.creditConnLocked(n)
		st.recv.Reset()
	}
	st.removeLocked()
}

func (st *Stream) maybeRemoveLocked() {
	if st.finWritten && st.recvFin {
		st.removeLocked()
	}
}

// OnEnd has f run, in a goroutine of its own, once the stream has ended
// in either direction's way: both closed, reset, or the session gone. If
// it already has, f runs at once.
func (st *Stream) OnEnd(f func()) {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.removed || s.err != nil {
		go f()
		return
	}
	st.onEnd = f
}

func (st *Stream) removeLocked() {
	st.finishServiceLocked()
	if st.removed {
		return
	}
	if st.s.cfg.Observer != nil {
		st.endObserved("")
	}
	st.removed = true
	if st.kept {
		st.s.kept--
	}
	if f := st.onEnd; f != nil {
		st.onEnd = nil
		go f()
	}
	delete(st.s.streams, st.id)
	delete(st.s.ctrl.windows, st.id)
	if st.s.goAway {
		// The last stream may leave the session drained.
		st.s.wakeWriter()
	}
}
