package compress

import (
	"bytes"
	"errors"
	"io"
	"os"
	"sync"
	"testing"
	"time"
)

// gateSink is a memSink whose Reserve waits while the gate is closed, as
// a stream out of credit does; it counts blocks and their data sizes.
type gateSink struct {
	mu     sync.Mutex
	cond   *sync.Cond
	open   bool
	err    error
	sink   memSink
	closed bool
}

func newGateSink(open bool) *gateSink {
	s := &gateSink{open: open}
	s.cond = sync.NewCond(&s.mu)
	return s
}

func (s *gateSink) setOpen(open bool) {
	s.mu.Lock()
	s.open = open
	s.cond.Broadcast()
	s.mu.Unlock()
}

func (s *gateSink) fail(err error) {
	s.mu.Lock()
	s.err = err
	s.cond.Broadcast()
	s.mu.Unlock()
}

func (s *gateSink) Reserve(n int, _ bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	waited := false
	for !s.open && s.err == nil {
		waited = true
		s.cond.Wait()
	}
	if s.err != nil {
		return waited, s.err
	}
	_, err := s.sink.Reserve(n, true)
	return waited, err
}

func (s *gateSink) WriteReserved(p []byte, n int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sink.WriteReserved(p, n)
}

func (s *gateSink) closeWrite() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return s.err
}

// wire returns what the sink holds, and whether the direction ended.
func (s *gateSink) wire() ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.sink.Bytes()), s.closed
}

// blockSizes returns the data size of each block of wire.
func blockSizes(t *testing.T, wire []byte) []int {
	t.Helper()
	var sizes []int
	for len(wire) > 0 {
		head, n := uvarint(wire)
		size := int(head >> 1)
		wire = wire[n:]
		if head&1 == 1 {
			wire = wire[size:]
		} else {
			l, m := uvarint(wire)
			wire = wire[m+int(l):]
		}
		sizes = append(sizes, size)
	}
	return sizes
}

func uvarint(b []byte) (uint64, int) {
	var v uint64
	for i, c := range b {
		v |= uint64(c&0x7f) << (7 * i)
		if c < 0x80 {
			return v, i + 1
		}
	}
	return 0, 0
}

func decodeWire(t *testing.T, wire []byte) []byte {
	t.Helper()
	got, err := io.ReadAll(NewReader(bytes.NewReader(wire)))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// busy has q take writes as a burst's: queued, never written at once.
func busy(q *Queue) *Queue {
	q.mu.Lock()
	q.last = time.Now().Add(time.Hour)
	q.mu.Unlock()
	return q
}

// TestQueueQuiet: a write to a quiet stream is sent by the caller, before
// Write returns, with no goroutine; one right behind it is queued.
func TestQueueQuiet(t *testing.T) {
	s := newGateSink(true)
	q := NewQueue(NewWriter(s, nil), s.closeWrite)
	first := []byte("a lone interactive write")
	if _, err := q.Write(first); err != nil {
		t.Fatal(err)
	}
	q.mu.Lock()
	running := q.running
	q.mu.Unlock()
	if wire, _ := s.wire(); running || len(blockSizes(t, wire)) != 1 {
		t.Fatalf("running %v, %d bytes sent", running, len(wire))
	}
	// Right behind it (as busy has it, whatever the test's own pace):
	// queued, and sent by the goroutine.
	s.setOpen(false)
	if _, err := busy(q).Write(first); err != nil {
		t.Fatal(err)
	}
	s.setOpen(true)
	if err := q.Flush(); err != nil {
		t.Fatal(err)
	}
	if wire, _ := s.wire(); !bytes.Equal(decodeWire(t, wire), append(first, first...)) {
		t.Fatal("data differs")
	}
}

// TestQueueCoalesces: a lone write is sent at once as a block of its own;
// writes made while a block waits for credit go together into the next
// block, never past MaxBlock.
func TestQueueCoalesces(t *testing.T) {
	s := newGateSink(true)
	q := NewQueue(NewWriter(s, nil), s.closeWrite)
	first := []byte("a lone interactive write")
	if _, err := q.Write(first); err != nil {
		t.Fatal(err)
	}
	// Sent without any later write.
	if err := q.Flush(); err != nil {
		t.Fatal(err)
	}
	wire, _ := s.wire()
	if sizes := blockSizes(t, wire); len(sizes) != 1 || sizes[0] != len(first) {
		t.Fatalf("blocks %v", sizes)
	}
	// Out of credit: the next block waits, and the writes behind it
	// gather, up to MaxBlock at a time.
	s.setOpen(false)
	busy(q)
	msg := bytes.Repeat([]byte(`{"seq":1,"text":"a record of a burst"} `), 25)
	want := append([]byte(nil), first...)
	done := make(chan error, 1)
	go func() {
		for range 3 * MaxBlock / len(msg) {
			if _, err := q.Write(msg); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for range 3 * MaxBlock / len(msg) {
		want = append(want, msg...)
	}
	time.Sleep(20 * time.Millisecond)
	s.setOpen(true)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := q.Flush(); err != nil {
		t.Fatal(err)
	}
	wire, _ = s.wire()
	sizes := blockSizes(t, wire)
	if len(sizes) > 2+len(want)/MaxBlock+1 {
		t.Fatalf("%d blocks for %d bytes: %v", len(sizes), len(want), sizes)
	}
	for _, n := range sizes {
		if n > MaxBlock {
			t.Fatalf("block of %d", n)
		}
	}
	if !bytes.Equal(decodeWire(t, wire), want) {
		t.Fatal("data differs")
	}
}

// TestQueueModes: data written with compression off goes plain, never in
// a block with compressed data, whatever was queued before it.
func TestQueueModes(t *testing.T) {
	s := newGateSink(false)
	q := busy(NewQueue(NewWriter(s, nil), s.closeWrite))
	before := bytes.Repeat([]byte("compressed "), 40)
	secret := []byte("a secret, sent as it is")
	if _, err := q.Write(before); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		q.SetCompression(false)
		_, err := q.Write(secret)
		q.SetCompression(true)
		if err == nil {
			_, err = q.Write(before)
		}
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	s.setOpen(true)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := q.Flush(); err != nil {
		t.Fatal(err)
	}
	wire, _ := s.wire()
	if !bytes.Contains(wire, append([]byte{byte(len(secret)*2 + 1)}, secret...)) {
		t.Fatalf("the secret is not a plain block of its own: %x", wire)
	}
	if !bytes.Equal(decodeWire(t, wire), bytes.Join([][]byte{before, secret, before}, nil)) {
		t.Fatal("data differs")
	}
}

// TestQueueDeadline: past the deadline a write waiting for room returns,
// having queued what it could; what it queued is still sent.
func TestQueueDeadline(t *testing.T) {
	s := newGateSink(false)
	q := busy(NewQueue(NewWriter(s, nil), s.closeWrite))
	q.SetDeadline(time.Now().Add(30 * time.Millisecond))
	big := bytes.Repeat([]byte("x"), 5*MaxBlock)
	n, err := q.Write(big)
	if !errors.Is(err, os.ErrDeadlineExceeded) || n == 0 || n >= len(big) {
		t.Fatalf("%d, %v", n, err)
	}
	q.SetDeadline(time.Time{})
	s.setOpen(true)
	if err := q.Flush(); err != nil {
		t.Fatal(err)
	}
	wire, _ := s.wire()
	if got := decodeWire(t, wire); len(got) != n {
		t.Fatalf("sent %d of %d queued", len(got), n)
	}
}

// TestQueueCloseWrite: the direction ends after what is queued; later
// writes fail. Close instead drops what is queued.
func TestQueueCloseWrite(t *testing.T) {
	s := newGateSink(false)
	q := busy(NewQueue(NewWriter(s, nil), s.closeWrite))
	msg := bytes.Repeat([]byte("queued "), 100)
	if _, err := q.Write(msg); err != nil {
		t.Fatal(err)
	}
	if err := q.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, closed := s.wire(); closed {
		t.Fatal("closed before the queue was sent")
	}
	if _, err := q.Write(msg); !errors.Is(err, ErrWriteClosed) {
		t.Fatal(err)
	}
	s.setOpen(true)
	_ = q.Flush()
	wire, closed := s.wire()
	if !closed || !bytes.Equal(decodeWire(t, wire), msg) {
		t.Fatalf("closed %v, %d bytes", closed, len(wire))
	}

	// Close: the stream ended; what is queued is dropped.
	s = newGateSink(false)
	q = busy(NewQueue(NewWriter(s, nil), s.closeWrite))
	if _, err := q.Write(msg); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Write(msg); err != nil {
		t.Fatal(err)
	}
	s.fail(errDeadline)
	q.Close()
	_ = q.Flush()
	if _, err := q.Write(msg); err == nil {
		t.Fatal("wrote after Close")
	}
	if wire, closed := s.wire(); len(wire) != 0 || closed {
		t.Fatalf("sent %d bytes, closed %v", len(wire), closed)
	}
}

// TestQueueError: the first error sending meets is every later write's.
func TestQueueError(t *testing.T) {
	s := newGateSink(true)
	q := NewQueue(NewWriter(s, nil), s.closeWrite)
	s.fail(errDeadline)
	_, _ = q.Write([]byte("lost"))
	_ = q.Flush()
	if _, err := q.Write([]byte("more")); !errors.Is(err, errDeadline) {
		t.Fatal(err)
	}
	if err := q.CloseWrite(); !errors.Is(err, errDeadline) {
		t.Fatal(err)
	}
}

// TestQueueBudget: the budget counts a queue's buffers while it sends what
// it holds, and no longer once it is empty; with no room for them, writes
// are made by their callers, still all sent, in order.
func TestQueueBudget(t *testing.T) {
	b := NewBudget(4<<20, 0)
	s := newGateSink(false)
	q := busy(NewQueue(NewWriter(s, b), s.closeWrite))
	msg := bytes.Repeat([]byte(`{"seq":1,"text":"a record"} `), 40)
	if _, err := q.Write(msg); err != nil {
		t.Fatal(err)
	}
	if u := b.Used(); u < QueueBytes {
		t.Fatalf("%d bytes counted while queued", u)
	}
	s.setOpen(true)
	if err := q.Flush(); err != nil {
		t.Fatal(err)
	}
	if u := b.Used(); u != EncoderBytes {
		t.Fatalf("%d bytes counted once sent, want the encoder's %d", u, EncoderBytes)
	}
	// Room for an encoder only: no queue, every write the caller's.
	tight := NewBudget(EncoderBytes, 0)
	s = newGateSink(true)
	q = NewQueue(NewWriter(s, tight), s.closeWrite)
	var want []byte
	for range 200 {
		busy(q)
		if _, err := q.Write(msg); err != nil {
			t.Fatal(err)
		}
		want = append(want, msg...)
		q.mu.Lock()
		queued := q.queue != nil || q.reserved
		q.mu.Unlock()
		if queued {
			t.Fatal("queued without room")
		}
	}
	if u := tight.Used(); u > EncoderBytes {
		t.Fatalf("%d bytes counted", u)
	}
	wire, _ := s.wire()
	if !bytes.Equal(decodeWire(t, wire), want) {
		t.Fatal("data differs")
	}
}

// TestWriterBlocksAsEncoder: a Writer's blocks, made in place, are the
// bytes an Encoder appends for the same data.
func TestWriterBlocksAsEncoder(t *testing.T) {
	msgs := jsonLog(5, 200_000)
	s := &memSink{}
	w := NewWriter(s, nil)
	w.noSkip = true
	e := NewEncoder()
	var want []byte
	for _, m := range msgs {
		if _, err := w.Write(m); err != nil {
			t.Fatal(err)
		}
		want, _ = e.AppendDeflate(want, m)
	}
	if !bytes.Equal(s.Bytes(), want) {
		t.Fatal("the Writer's blocks differ from the Encoder's")
	}
}

// TestQueuePairs: a queue holding the connection's one helper makes a
// burst's blocks two at a time; the budget counts the helper while it is
// held, another queue of the connection gets none, and the blocks are of
// one context, as compress/flate decodes them too.
func TestQueuePairs(t *testing.T) {
	b := NewBudget(4<<20, 0)
	s := newGateSink(false)
	q := busy(NewQueue(NewWriter(s, b), s.closeWrite))
	data := bytes.Join(jsonLog(9, 600_000), nil)
	done := make(chan error, 1)
	go func() {
		_, err := q.Write(data)
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	q.mu.Lock()
	helped := q.helper != nil
	q.mu.Unlock()
	if !helped {
		t.Fatal("no helper with room for it")
	}
	if u := b.Used(); u < QueueBytes+HelperBytes {
		t.Fatalf("%d bytes counted with a helper", u)
	}
	// The connection's one helper is taken: another queue goes alone.
	other := busy(NewQueue(NewWriter(newGateSink(false), b), func() error { return nil }))
	other.mu.Lock()
	if !other.reserve() || other.helper != nil {
		t.Fatal("a second helper, or no queue")
	}
	other.mu.Unlock()
	s.setOpen(true)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := q.Flush(); err != nil {
		t.Fatal(err)
	}
	wire, _ := s.wire()
	if !bytes.Equal(decodeWire(t, wire), data) {
		t.Fatal("data differs")
	}
	if std, ok := decodeStd(wire); !ok || !bytes.Equal(std, data) {
		t.Fatal("compress/flate disagrees")
	}
	q.mu.Lock()
	helped = q.helper != nil
	q.mu.Unlock()
	if helped {
		t.Fatal("the helper outlived the burst")
	}
}

// TestReaderBudget: a reader's context counts from its first deflate
// block to its end, and a block's body and output while it decodes them;
// it takes an idle writer's encoder where it must, and without room it
// refuses the block with ErrMemory.
func TestReaderBudget(t *testing.T) {
	var wire bytes.Buffer
	w := NewWriter(&bufSink{&wire}, nil)
	msg := bytes.Repeat([]byte("decode me "), 300)
	for range 3 {
		_, _ = w.Write(msg)
	}
	b := NewBudget(4<<20, 0)
	r := NewBoundedReader(bytes.NewReader(wire.Bytes()), b)
	buf := make([]byte, 100)
	if _, err := r.Read(buf); err != nil {
		t.Fatal(err)
	}
	if u := b.Used(); u != WindowBytes+OutBytes {
		t.Fatalf("%d bytes counted while output waits", u)
	}
	if _, err := io.ReadAll(r); err != nil {
		t.Fatal(err)
	}
	if u := b.Used(); u != 0 {
		t.Fatalf("%d bytes counted at the end", u)
	}
	// Room only once an idle writer gives up its encoder.
	need := WindowBytes + BodyBytes + OutBytes
	b = NewBudget(EncoderBytes+need-1, 0)
	idle := NewWriter(&memSink{}, b)
	_, _ = idle.Write(msg)
	r = NewBoundedReader(bytes.NewReader(wire.Bytes()), b)
	if got, err := io.ReadAll(r); err != nil || len(got) != 3*len(msg) {
		t.Fatal(len(got), err)
	}
	// No room at all: refused.
	r = NewBoundedReader(bytes.NewReader(wire.Bytes()), NewBudget(need-1, 0))
	if _, err := r.Read(buf); !errors.Is(err, ErrMemory) {
		t.Fatal(err)
	}
	if _, err := r.Read(buf); !errors.Is(err, ErrMemory) {
		t.Fatal("not final", err)
	}
}

// TestQueueNoIdleReservation: a write that starts no work (empty, or past
// its deadline) leaves nothing reserved, the connection's helper either,
// and CloseWrite gives back what an idle queue holds.
func TestQueueNoIdleReservation(t *testing.T) {
	b := NewBudget(4<<20, 0)
	s := newGateSink(true)
	q := busy(NewQueue(NewWriter(s, b), s.closeWrite))
	held := func() (bool, bool) {
		q.mu.Lock()
		defer q.mu.Unlock()
		return q.reserved, q.helper != nil
	}
	if n, err := q.Write(nil); n != 0 || err != nil {
		t.Fatal(n, err)
	}
	if r, h := held(); r || h || b.Used() != 0 {
		t.Fatalf("reserved %v, helper %v, %d bytes after an empty write", r, h, b.Used())
	}
	busy(q)
	q.SetDeadline(time.Now().Add(-time.Second))
	late := false
	s.mu.Lock()
	s.err = nil
	s.mu.Unlock()
	lateSink := &lateSink{gateSink: s, late: &late}
	q.w.dst = lateSink
	late = true
	if _, err := q.Write([]byte("late")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	if r, h := held(); r || h {
		t.Fatalf("reserved %v, helper %v after a write past its deadline", r, h)
	}
	// Another queue of the connection may take the helper now.
	other := busy(NewQueue(NewWriter(newGateSink(false), b), func() error { return nil }))
	other.mu.Lock()
	ok := other.reserve() && other.helper != nil
	other.release()
	other.mu.Unlock()
	if !ok {
		t.Fatal("the helper was kept by an idle queue")
	}
	q.SetDeadline(time.Time{})
	if err := q.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if r, h := held(); r || h {
		t.Fatalf("reserved %v, helper %v after CloseWrite", r, h)
	}
	if u := b.Used(); u != 0 {
		t.Fatalf("%d bytes counted at the end", u)
	}
}

// lateSink is a gateSink past its write deadline: a reservation that is
// not patient fails.
type lateSink struct {
	*gateSink
	late *bool
}

func (s *lateSink) Reserve(n int, patient bool) (bool, error) {
	if *s.late && !patient {
		return false, os.ErrDeadlineExceeded
	}
	return s.gateSink.Reserve(n, patient)
}

// TestQueueDrain: Drain waits until what is queued is handed over, which
// the encoder does patiently, whatever the write deadline, but returns
// os.ErrDeadlineExceeded at the deadline, leaving it queued. With credit,
// Drain returns once it is sent.
func TestQueueDrain(t *testing.T) {
	s := newGateSink(false)
	q := busy(NewQueue(NewWriter(s, nil), s.closeWrite))
	msg := bytes.Repeat([]byte("queued "), 100)
	if _, err := q.Write(msg); err != nil {
		t.Fatal(err)
	}
	q.SetDeadline(time.Now().Add(50 * time.Millisecond))
	start := time.Now()
	if err := q.Drain(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("drain: %v", err)
	}
	if took := time.Since(start); took < 40*time.Millisecond || took > 2*time.Second {
		t.Fatalf("drained after %v", took)
	}
	if wire, _ := s.wire(); len(wire) != 0 {
		t.Fatalf("%d bytes sent", len(wire))
	}
	q.SetDeadline(time.Now().Add(5 * time.Second))
	time.AfterFunc(20*time.Millisecond, func() { s.setOpen(true) })
	if err := q.Drain(); err != nil {
		t.Fatal(err)
	}
	if wire, _ := s.wire(); !bytes.Equal(decodeWire(t, wire), msg) {
		t.Fatal("data differs")
	}
}
