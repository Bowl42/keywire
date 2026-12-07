package compress

import (
	"errors"
	"os"
	"sync"
	"time"
)

// ErrWriteClosed is a Queue's write error once CloseWrite was called or
// the queue was closed.
var ErrWriteClosed = errors.New("compress: write side closed")

// quietGap is how long a stream must have gone without writing for its
// next write to be encoded by the caller. Writes closer together than the
// time a small block takes to encode (5 to 15 µs) are a burst, which the
// queue gathers; writes further apart could not have been gathered.
const quietGap = 20 * time.Microsecond

// queueBufs hold what a Queue has taken in and not yet encoded, for as
// long as it holds any; pairBufs, twice as large, those of a queue making
// two blocks at once.
var (
	queueBufs = sync.Pool{New: func() any { b := make([]byte, 0, MaxBlock); return &b }}
	pairBufs  = sync.Pool{New: func() any { b := make([]byte, 0, 2*MaxBlock); return &b }}
)

// Queue writes into a Writer, coalescing bursts, and making a burst's
// blocks two at a time where the connection's budget lends it a helper
// encoder. A write to a stream quiet
// for at least quietGap, with nothing queued, is encoded at once by the
// caller, alone, as a Writer writes: a lone interactive write costs no
// handoff. Writes coming closer together go into a queue of at most
// MaxBlock bytes and return; a goroutine of the queue's own, running only
// while it holds data, takes all of it as the next block, so that a burst
// goes in blocks of up to MaxBlock, encoded beside the application
// producing it and the transport sending it. Nothing waits for later
// writes, and no timer is involved: the gap only chooses who encodes.
type Queue struct {
	// ObserveWait, installed before writes, reports queue waits.
	ObserveWait func(bool, time.Duration)

	w          *Writer
	closeWrite func() error

	mu   sync.Mutex
	cond *sync.Cond
	// queue holds data written and not yet taken, all of one mode (plain
	// when written with compression off); spare is the goroutine's buffer,
	// given back once encoded. Both come from queueBufs, and go back once
	// the goroutine finds nothing more to take.
	queue, spare []byte
	queuePlain   bool
	compress     bool
	running      bool
	// closing: CloseWrite was called, and closeWrite runs once the queue
	// is sent; closed: Close was called. err is the first error writing
	// met, which every later write returns.
	closing, closed bool
	err             error
	deadline        time.Time
	timer           *time.Timer
	// last is when a write last returned; reserved is set while the
	// budget counts the queue's buffers, from the goroutine's start to
	// its end.
	last     time.Time
	reserved bool
	// helper, while the queue holds the connection's helper encoder,
	// makes every second block of a burst, at once with the first;
	// the queue then holds up to 2*MaxBlock.
	helper *deflater
}

// size is how much the queue holds at most.
func (q *Queue) size() int {
	if q.helper != nil {
		return 2 * MaxBlock
	}
	return MaxBlock
}

// NewQueue makes a Queue writing into w, compressing until told
// otherwise; closeWrite ends the direction, once everything queued is sent.
func NewQueue(w *Writer, closeWrite func() error) *Queue {
	q := &Queue{w: w, closeWrite: closeWrite, compress: true}
	q.cond = sync.NewCond(&q.mu)
	return q
}

// SetCompression turns compression of later writes on or off; data
// written with it off goes plain, outside the context.
func (q *Queue) SetCompression(on bool) {
	q.mu.Lock()
	q.compress = on
	q.mu.Unlock()
}

// Compressing reports whether writes are being compressed.
func (q *Queue) Compressing() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.compress && !q.closed
}

// SetDeadline makes Write return os.ErrDeadlineExceeded from t on, having
// queued what it could; zero means none. What is queued is sent whatever
// the deadline.
func (q *Queue) SetDeadline(t time.Time) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.deadline = t
	if q.timer != nil {
		q.timer.Stop()
		q.timer = nil
	}
	if d := time.Until(t); !t.IsZero() && d > 0 {
		q.timer = time.AfterFunc(d, func() {
			q.mu.Lock()
			q.cond.Broadcast()
			q.mu.Unlock()
		})
	}
	q.cond.Broadcast()
}

// Write writes p at once if the stream was quiet, else queues it,
// waiting for room as the goroutine takes what is queued.
func (q *Queue) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	defer func() {
		q.last = time.Now()
		// A reservation that started no work goes back.
		if !q.running {
			q.release()
		}
	}()
	// A write past its deadline is the caller's, which heeds it.
	if q.err == nil && !q.closing && !q.closed && !q.running && len(q.queue) == 0 &&
		(time.Since(q.last) >= quietGap || expired(q.deadline) || !q.reserve()) {
		return q.writeNow(p, q.compress)
	}
	plain := !q.compress
	written := 0
	for len(p) > 0 {
		// Room, for data of this mode: a queue holds one mode only.
		for q.err == nil && !q.closing && !q.closed &&
			(len(q.queue) == q.size() || len(q.queue) > 0 && q.queuePlain != plain) {
			if expired(q.deadline) {
				return written, os.ErrDeadlineExceeded
			}
			q.wait()
		}
		switch {
		case q.err != nil:
			return written, q.err
		case q.closing || q.closed:
			return written, ErrWriteClosed
		case expired(q.deadline):
			return written, os.ErrDeadlineExceeded
		}
		if q.queue == nil && !q.reserve() {
			// No room for a queue: written by the caller once nothing
			// else is being written.
			for q.err == nil && !q.closing && !q.closed && (q.running || len(q.queue) > 0) {
				if expired(q.deadline) {
					return written, os.ErrDeadlineExceeded
				}
				q.wait()
			}
			switch {
			case q.err != nil:
				return written, q.err
			case q.closing || q.closed:
				return written, ErrWriteClosed
			}
			n, err := q.writeNow(p, !plain)
			return written + n, err
		}
		if q.queue == nil {
			pool := &queueBufs
			if q.helper != nil {
				pool = &pairBufs
			}
			q.queue = (*pool.Get().(*[]byte))[:0]
		}
		n := min(len(p), q.size()-len(q.queue))
		q.queue = append(q.queue, p[:n]...)
		q.queuePlain = plain
		written += n
		p = p[n:]
		if !q.running {
			// The queue was empty: the room was reserved just before.
			q.running = true
			go q.run()
		}
	}
	return written, nil
}

// writeNow writes p in the caller, compressed if compress, as a Writer does, the write deadline
// heeded while it waits for credit; writes meanwhile queue behind it. The
// caller holds q.mu, with nothing queued or running.
func (q *Queue) writeNow(p []byte, compress bool) (int, error) {
	q.running = true
	q.mu.Unlock()
	n, err := q.w.writeAs(p, compress, false)
	q.mu.Lock()
	// Past the deadline the stream carries on; any other error ends it.
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) && q.err == nil {
		q.err = err
	}
	if len(q.queue) > 0 && q.err == nil && !q.closed {
		go q.run()
		return n, err
	}
	q.running = false
	q.release()
	if q.closing && !q.closed {
		q.finish()
	}
	q.cond.Broadcast()
	return n, err
}

// reserve has the budget count the queue's buffers, before the queue
// takes data in; without room, writes are encoded by their callers, as a
// Writer's are, holding only the block being made. The caller holds
// q.mu, with nothing queued or running.
func (q *Queue) reserve() bool {
	if q.reserved {
		return true
	}
	b := q.w.budget
	if b != nil && !b.reserve(QueueBytes) {
		return false
	}
	q.reserved = true
	// The connection's one helper, where there is room for it: a burst
	// then goes two blocks at a time.
	if b == nil || b.reserveHelper() {
		q.helper = deflaters.Get().(*deflater)
	}
	return true
}

func expired(t time.Time) bool { return !t.IsZero() && !time.Now().Before(t) }

// run encodes and sends what is queued, a block at a time, until the queue
// is empty, then ends the direction if CloseWrite asked for it.
func (q *Queue) run() {
	q.mu.Lock()
	for q.err == nil && !q.closed && len(q.queue) > 0 {
		data, plain, helper := q.queue, q.queuePlain, q.helper
		q.queue, q.spare = q.spare, nil
		q.cond.Broadcast()
		q.mu.Unlock()
		var err error
		if helper != nil && !plain && len(data) > MaxBlock {
			helper, err = q.w.writePair(data, helper)
		} else {
			_, err = q.w.writeAs(data, !plain, true)
		}
		q.mu.Lock()
		// The encoder left over is the next helper.
		if helper != nil {
			q.helper = helper
		}
		q.spare = data[:0]
		if err != nil && q.err == nil {
			q.err = err
		}
	}
	q.running = false
	q.release()
	if q.closing && !q.closed {
		q.finish()
	}
	q.cond.Broadcast()
	q.mu.Unlock()
}

// release gives the buffers back, unless data is still queued, and with
// them their room in the budget. The caller holds q.mu.
func (q *Queue) release() {
	for _, b := range []*[]byte{&q.queue, &q.spare} {
		if *b != nil && (len(*b) == 0 || q.closed || q.err != nil) {
			buf := (*b)[:0]
			if cap(buf) == 2*MaxBlock {
				pairBufs.Put(&buf)
			} else {
				queueBufs.Put(&buf)
			}
			*b = nil
		}
	}
	if q.reserved && q.queue == nil && q.spare == nil {
		q.reserved = false
		b := q.w.budget
		if b != nil {
			b.release(QueueBytes)
		}
		if q.helper != nil {
			deflaters.Put(q.helper)
			q.helper = nil
			if b != nil {
				b.releaseHelper()
			}
		}
	}
}

// finish ends the direction and frees the encoder. The caller holds q.mu,
// with nothing queued or running.
func (q *Queue) finish() {
	q.closed = true
	q.release()
	if err := q.closeWrite(); err != nil && q.err == nil {
		q.err = err
	}
	q.w.Close()
}

// CloseWrite has the direction end once everything queued is sent; it
// does not wait. Later writes return ErrWriteClosed.
func (q *Queue) CloseWrite() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closing || q.closed {
		return q.err
	}
	q.closing = true
	q.cond.Broadcast()
	if !q.running {
		q.finish()
	}
	return q.err
}

// Close drops what is queued and frees the encoder: the stream has ended.
// A block being sent finishes or fails first.
func (q *Queue) Close() {
	q.mu.Lock()
	q.closed = true
	if !q.running {
		q.release()
	}
	q.cond.Broadcast()
	q.mu.Unlock()
	q.w.Close()
}

// Drain waits, as Flush does, until everything queued is handed to the
// stream, but at most until the write deadline: past it, it returns
// os.ErrDeadlineExceeded, leaving what is queued. Queued data is written
// patiently, whatever the deadline; Drain is how a writer bounds that.
func (q *Queue) Drain() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	for q.running {
		if expired(q.deadline) {
			return os.ErrDeadlineExceeded
		}
		q.wait()
	}
	return q.err
}

// Flush waits until everything queued is sent, or writing failed, and
// returns the error writing met.
func (q *Queue) Flush() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	for q.running {
		q.wait()
	}
	return q.err
}

func (q *Queue) wait() {
	if q.ObserveWait == nil {
		q.cond.Wait()
		return
	}
	start := time.Now()
	q.ObserveWait(true, 0)
	q.cond.Wait()
	q.ObserveWait(false, time.Since(start))
}
