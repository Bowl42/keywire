package compress

import (
	"cmp"
	"slices"
	"sync"
	"time"
	"unsafe"
)

// Sink takes the blocks a Writer makes. Reserve waits for credit for n
// bytes and takes it, reporting whether it had to wait; past the write
// deadline it takes none and fails, unless patient, when it waits
// whatever the deadline. WriteReserved sends p, at most the reserved n,
// and gives back the rest. Between them nothing else writes.
type Sink interface {
	Reserve(n int, patient bool) (waited bool, err error)
	WriteReserved(p []byte, reserved int) error
}

// Memory a compressing direction holds: an encoder while it has one, else
// at most its context; while its queue holds data, the queue's buffers
// and the block being made.
const (
	EncoderBytes = int(unsafe.Sizeof(deflater{}))
	WindowBytes  = Window
	QueueBytes   = 2*MaxBlock + 2*maxUvarintLen + MaxBlock + Slack
	// HelperBytes is what a queue that makes two blocks at once holds
	// besides: the second encoder, its queue and spare buffers twice as
	// large, and the second block being made.
	HelperBytes = EncoderBytes + 2*MaxBlock + 2*maxUvarintLen + MaxBlock + Slack
)

var (
	deflaters = sync.Pool{New: func() any { return new(deflater) }}
	// blockBufs hold a block for the length of its making and sending.
	blockBufs = sync.Pool{New: func() any { b := make([]byte, 0, MaxEncoded(MaxBlock)); return &b }}
)

// Budget bounds the memory the Writers given it hold, all together: an
// encoder (EncoderBytes) for each writing with one, the context
// (WindowBytes) for each that had one taken, and the buffers
// (QueueBytes) of each Queue sending what it holds. A Writer short of room takes
// it from those used longest ago: first their encoders, keeping their
// contexts, then their contexts, which they then start again without.
// Neither changes what the peer decodes; a Writer that finds no room at
// all writes plain blocks. A Writer that has not written for idle gives
// its encoder up too, keeping its context, so that a stream between
// bursts holds 32 KiB.
type Budget struct {
	mu sync.Mutex
	// helping is set while a queue of the connection holds its one
	// helper encoder, making two blocks at once.
	helping bool
	limit   int
	idle    time.Duration
	used    int
	tick    uint64
	holders map[*Writer]struct{}
	sweep   *time.Timer
}

// NewBudget returns a budget of limit bytes whose writers give their
// encoders up after idle without writing; never if idle is 0.
func NewBudget(limit int, idle time.Duration) *Budget {
	return &Budget{limit: limit, idle: idle, holders: map[*Writer]struct{}{}}
}

// armLocked has the idle encoders swept once idle has passed.
func (b *Budget) armLocked() {
	if b.idle > 0 && b.sweep == nil {
		b.sweep = time.AfterFunc(b.idle, b.sweepIdle)
	}
}

// sweepIdle takes the encoders of writers idle for b.idle, and looks
// again later while any encoder is held.
func (b *Budget) sweepIdle() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweep = nil
	now := time.Now()
	held := false
	for v := range b.holders {
		if !v.mu.TryLock() {
			held = true // writing now
			continue
		}
		if v.enc != nil {
			if now.Sub(v.at) >= b.idle {
				v.shrink(true)
			} else {
				held = true
			}
		}
		v.mu.Unlock()
	}
	if held {
		b.armLocked()
	}
}

// Used reports the bytes held.
func (b *Budget) Used() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// grow gives w need more bytes, taking them from others if it must. The
// caller holds w.mu.
func (b *Budget) grow(w *Writer, need int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tick++
	w.used, w.at = b.tick, time.Now()
	if b.used+need > b.limit && !b.take(w, b.used+need-b.limit) {
		return false
	}
	b.used += need
	w.held += need
	b.holders[w] = struct{}{}
	b.armLocked()
	return true
}

// take frees at least n bytes from writers other than w, least recently
// used first: encoders, then contexts. Writers busy writing are skipped.
func (b *Budget) take(w *Writer, n int) bool {
	others := make([]*Writer, 0, len(b.holders))
	for v := range b.holders {
		if v != w {
			others = append(others, v)
		}
	}
	slices.SortFunc(others, func(x, y *Writer) int { return int(x.used) - int(y.used) })
	freed := 0
	for _, pass := range []bool{true, false} {
		for _, v := range others {
			if freed >= n {
				return true
			}
			if !v.mu.TryLock() {
				continue
			}
			freed += v.shrink(pass)
			v.mu.Unlock()
		}
	}
	return freed >= n
}

// reserve takes n bytes for a queue if they are free with room for an
// encoder besides: a queue is worth less than an encoder or a context,
// its own stream's or another's, and never takes one's place. release
// gives them back.
func (b *Budget) reserve(n int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used+n+EncoderBytes > b.limit {
		return false
	}
	b.used += n
	return true
}

// reserveHelper takes the connection's one helper encoder, and the room
// it needs (HelperBytes), if both are free with room for an encoder
// besides; releaseHelper gives them back.
func (b *Budget) reserveHelper() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.helping || b.used+HelperBytes+EncoderBytes > b.limit {
		return false
	}
	b.helping = true
	b.used += HelperBytes
	return true
}

func (b *Budget) releaseHelper() {
	b.mu.Lock()
	b.helping = false
	b.used -= HelperBytes
	b.mu.Unlock()
}

// reserveDecode takes n bytes for a decoding direction, from writers if
// it must, as grow does for an encoder: a block that arrived must be
// decoded, while an encoder or a context given up costs only ratio.
func (b *Budget) reserveDecode(n int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used+n > b.limit && !b.take(nil, b.used+n-b.limit) {
		return false
	}
	b.used += n
	return true
}

func (b *Budget) release(n int) {
	b.mu.Lock()
	b.used -= n
	b.mu.Unlock()
}

func (b *Budget) touch(w *Writer) {
	b.mu.Lock()
	b.tick++
	w.used, w.at = b.tick, time.Now()
	b.mu.Unlock()
}

// Data that does not compress is not worth an encoder's time: a writer
// samples what its deflate blocks make of skipSample bytes, and where
// they come to skipRatio of the data or more (random data, media, data
// already compressed: about 1.001; the JSON and protobuf-like workloads:
// 0.13 to 0.44), it sends the next skipFirst bytes plain, then probes
// again; each probe that fails doubles the plain run, up to skipMost.
// A deflate block of fastFrom bytes or more, whose credit was there at
// once, is made with the encoder's fast path: so large a block is a
// burst's (or a large write's), and credit at once means the link keeps
// up with the encoder, which is then what limits the transfer. A block
// that waited for credit is made at full strength, the link being what
// limits it.
const fastFrom = 32 << 10

const (
	skipSample = 16 << 10
	skipRatio  = 0.95
	skipFirst  = 64 << 10
	skipMost   = 1 << 20
)

// Writer encodes one direction of a stream into blocks, each sent whole
// or not at all.
type Writer struct {
	mu       sync.Mutex
	dst      Sink
	compress bool
	budget   *Budget
	// enc is the encoder while the writer has one; ctx its context while
	// it has none (nil also when it never had, or gave it up).
	enc    *deflater
	ctx    []byte
	closed bool
	// held is what the budget counts for the writer, and used when it
	// last wrote; both under the budget's lock.
	held int
	used uint64
	at   time.Time
	// sampled and made are the data of deflate blocks since the last
	// decision, and what they came to; plain is how much data still goes
	// plain, and run the length of the last plain run.
	sampled, made int
	plain, run    int
	// noSkip, set only by benchmarks, deflates whatever the data.
	noSkip bool
	// waited is set when the last block's credit was not there at once.
	waited bool
}

// NewWriter makes a Writer that compresses until told otherwise, its
// memory counted in budget, if not nil.
func NewWriter(dst Sink, budget *Budget) *Writer {
	return &Writer{dst: dst, compress: true, budget: budget}
}

// SetCompression turns compression of later writes on or off; data
// written with it off goes plain, outside the context.
func (w *Writer) SetCompression(on bool) {
	w.mu.Lock()
	w.compress = on
	w.mu.Unlock()
}

func (w *Writer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.write(p, w.compress, false)
}

// writeAs writes p compressed if compress (and the writer can), whatever
// SetCompression said; patient, it waits for credit past the deadline.
func (w *Writer) writeAs(p []byte, compress, patient bool) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.write(p, compress, patient)
}

// write sends p in blocks of at most MaxBlock. The caller holds w.mu.
func (w *Writer) write(p []byte, compress, patient bool) (int, error) {
	written := 0
	for len(p) > 0 {
		chunk := p[:min(len(p), MaxBlock)]
		if err := w.block(chunk, compress, patient); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

// block sends chunk as one block. The caller holds w.mu.
func (w *Writer) block(chunk []byte, compress, patient bool) error {
	deflate := compress && !w.closed && (w.plain <= 0 || w.noSkip) && w.encoder()
	max := maxUvarintLen + len(chunk)
	if deflate {
		max = MaxEncoded(len(chunk))
	}
	waited, err := w.dst.Reserve(max, patient)
	if err != nil {
		return err
	}
	w.waited = waited
	// The block is made in a buffer held only while it is made and handed
	// on, never while credit is awaited: a writer between blocks holds
	// none.
	bp := blockBufs.Get().(*[]byte)
	defer blockBufs.Put(bp)
	var buf []byte
	if deflate {
		fast := len(chunk) >= fastFrom && !waited
		buf, err = deflateInPlace(w.enc, (*bp)[:0], chunk, fast)
	} else {
		buf = AppendPlain((*bp)[:0], chunk)
	}
	if err != nil {
		_ = w.dst.WriteReserved(nil, max)
		return err
	}
	if deflate {
		w.sample(len(chunk), len(buf))
	}
	if err := w.dst.WriteReserved(buf, max); err != nil {
		return err
	}
	// Only plain data sent counts against the plain run.
	if !deflate && w.plain > 0 {
		w.plain -= len(chunk)
	}
	return nil
}

// writePair writes data, more than MaxBlock and at most 2*MaxBlock
// bytes, as two deflate blocks made at once on two cores: the first with
// the writer's encoder, continuing its context; the second with helper,
// reset with the first block's last Window bytes, which is what the
// receiver's context will be. The blocks are those of any encoder that
// carries on from that context: nothing on the wire changes. helper then
// takes the writer's place, holding the context up to the end of data,
// and writePair returns the encoder left over, the next helper. Where
// the writer would not deflate the first block at once with the fast
// path (no encoder, data that does not compress, credit that was late),
// data goes block by block instead.
func (w *Writer) writePair(data []byte, helper *deflater) (*deflater, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.waited || w.plain > 0 && !w.noSkip || !w.encoder() {
		_, err := w.write(data, true, true)
		return helper, err
	}
	first, second := data[:MaxBlock], data[MaxBlock:]
	helper.reset(first[MaxBlock-Window:])
	ap, bp := blockBufs.Get().(*[]byte), blockBufs.Get().(*[]byte)
	defer func() { blockBufs.Put(ap); blockBufs.Put(bp) }()
	var outB []byte
	var errB error
	done := make(chan struct{})
	go func() {
		defer close(done)
		outB, errB = deflateInPlace(helper, (*bp)[:0], second, len(second) >= fastFrom)
	}()
	outA, errA := deflateInPlace(w.enc, (*ap)[:0], first, true)
	<-done
	if err := cmp.Or(errA, errB); err != nil {
		return helper, err
	}
	for _, b := range []struct {
		out  []byte
		size int
	}{{outA, len(first)}, {outB, len(second)}} {
		max := MaxEncoded(b.size)
		waited, err := w.dst.Reserve(max, true)
		if err != nil {
			return helper, err
		}
		w.waited = w.waited || waited
		if err := w.dst.WriteReserved(b.out, max); err != nil {
			return helper, err
		}
		w.sample(b.size, len(b.out))
	}
	w.enc, helper = helper, w.enc
	return helper, nil
}

// sample counts a deflate block of n bytes of data that came to made,
// and decides once it has seen skipSample bytes.
func (w *Writer) sample(n, made int) {
	w.sampled += n
	w.made += made
	if w.sampled < skipSample {
		return
	}
	if float64(w.made) >= skipRatio*float64(w.sampled) {
		w.run = min(max(2*w.run, skipFirst), skipMost)
		w.plain = w.run
	} else {
		w.run = 0
	}
	w.sampled, w.made = 0, 0
}

// encoder makes sure the writer has an encoder, set to its context; it
// reports false where the budget has no room for one.
func (w *Writer) encoder() bool {
	if w.enc != nil {
		if w.budget != nil {
			w.budget.touch(w)
		}
		return true
	}
	if w.budget != nil && !w.budget.grow(w, EncoderBytes-w.heldContext()) {
		return false
	}
	w.enc = deflaters.Get().(*deflater)
	w.enc.reset(w.ctx)
	w.ctx = nil
	return true
}

// heldContext is what the budget counts of the context the writer keeps
// for itself.
func (w *Writer) heldContext() int {
	if len(w.ctx) > 0 {
		return WindowBytes
	}
	return 0
}

// shrink gives up the encoder, keeping the context, or with encoders
// false the context; it returns the bytes freed. The caller holds w.mu
// and the budget's lock.
func (w *Writer) shrink(encoders bool) int {
	b := w.budget
	switch {
	case encoders && w.enc != nil:
		// The context it keeps is its encoder's window; an encoder that
		// never wrote leaves none, and then no charge.
		d := w.enc
		w.ctx = nil
		if d.end > 0 {
			w.ctx = append(make([]byte, 0, Window), d.win[max(0, d.end-Window):d.end]...)
		}
		w.enc = nil
		deflaters.Put(d)
		freed := EncoderBytes - w.heldContext()
		b.used -= freed
		w.held -= freed
		if w.held == 0 {
			delete(b.holders, w)
		}
		return freed
	case !encoders && w.enc == nil && len(w.ctx) > 0:
		w.ctx = nil
		b.used -= WindowBytes
		w.held -= WindowBytes
		delete(b.holders, w)
		return WindowBytes
	}
	return 0
}

// Close frees the encoder and context; later writes go plain.
func (w *Writer) Close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	w.closed = true
	w.ctx = nil
	if w.enc != nil {
		deflaters.Put(w.enc)
		w.enc = nil
	}
	if b := w.budget; b != nil {
		b.mu.Lock()
		b.used -= w.held
		w.held = 0
		delete(b.holders, w)
		b.mu.Unlock()
	}
}

// Compressing reports whether writes are being compressed.
func (w *Writer) Compressing() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.compress && !w.closed
}
