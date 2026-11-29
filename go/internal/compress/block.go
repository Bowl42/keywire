package compress

import (
	"encoding/binary"
	"errors"
	"io"
	"sync"
)

// MaxEncoded is the longest block carrying size bytes.
func MaxEncoded(size int) int { return 2*maxUvarintLen + size + Slack }

// AppendPlain appends a plain block of data, 1 to MaxBlock bytes.
func AppendPlain(dst, data []byte) []byte {
	dst = binary.AppendUvarint(dst, uint64(len(data))*2+1)
	return append(dst, data...)
}

// Encoder compresses one direction of a stream: its context runs from one
// block to the next.
type Encoder struct {
	d       *deflater
	scratch []byte
}

func NewEncoder() *Encoder { return &Encoder{d: new(deflater)} }

// Reset sets the encoder's context to the last Window bytes of dict, as
// an encoder taken back after a handoff is.
func (e *Encoder) Reset(dict []byte) { e.d.reset(dict) }

var errEncoder = errors.New("compress: encoder output out of bounds")

// AppendDeflate appends a deflate block of data, 1 to MaxBlock bytes.
func (e *Encoder) AppendDeflate(dst, data []byte) ([]byte, error) {
	var err error
	dst, e.scratch, err = appendDeflate(e.d, dst, e.scratch, data, false)
	return dst, err
}

// AppendDeflateFast appends a deflate block of data, 1 to MaxBlock bytes,
// made with the encoder's fast path, as a Writer makes a block of a burst.
func (e *Encoder) AppendDeflateFast(dst, data []byte) ([]byte, error) {
	var err error
	dst, e.scratch, err = appendDeflate(e.d, dst, e.scratch, data, true)
	return dst, err
}

// appendDeflate appends d's block of data to dst, the body made in
// scratch, which it returns for reuse; fast, with the fast path.
func appendDeflate(d *deflater, dst, scratch, data []byte, fast bool) ([]byte, []byte, error) {
	body := d.appendBlock(scratch[:0], data, fast)
	if len(body) < 1 || len(body) > len(data)+Slack {
		return dst, body, errEncoder
	}
	dst = binary.AppendUvarint(dst, uint64(len(data))*2)
	dst = binary.AppendUvarint(dst, uint64(len(body)))
	return append(dst, body...), body, nil
}

// deflateInPlace makes d's block of data in buf, the body written after
// room for the longest head, and the head then put right before it: no
// second buffer. It returns the block, a slice of buf while it fits.
func deflateInPlace(d *deflater, buf, data []byte, fast bool) ([]byte, error) {
	const room = 2 * maxUvarintLen
	out := d.appendBlock(buf[:room], data, fast)
	body := len(out) - room
	if body < 1 || body > len(data)+Slack {
		return nil, errEncoder
	}
	var head [room]byte
	h := binary.AppendUvarint(head[:0], uint64(len(data))*2)
	h = binary.AppendUvarint(h, uint64(body))
	start := room - len(h)
	copy(out[start:], h)
	return out[start:], nil
}

var bodies = sync.Pool{New: func() any { b := make([]byte, MaxBody+len(syncMarker)); return &b }}

const (
	phaseHead = iota
	phaseLength
	phaseBody
	phasePlain
)

// Reader decodes one direction of a stream from src. Errors from src
// other than io.EOF are returned as they are, and reading resumes where it
// stopped; ErrCorrupt is final.
type Reader struct {
	src   io.Reader
	phase int
	// uv collects the uvarint being read.
	uv    [maxUvarintLen]byte
	uvn   int
	size  int
	left  int // plain bytes still to read, or body bytes
	body  *[]byte
	bodyN int
	// ctx is the context, made at the first deflate block; outBuf holds
	// the last block's output while out, what the application has not
	// read of it, is not empty.
	ctx    *window
	outBuf *[]byte
	out    []byte
	err    error
	// closed is set by Close, after which nothing is read.
	closed bool
	// budget, if not nil, counts what the reader holds: the context from
	// the first deflate block on (ctxHeld), a block's body while it is
	// read and decoded (bodyHeld), its output while it is not all read
	// (outHeld).
	budget                     *Budget
	ctxHeld, bodyHeld, outHeld bool
	// ended is set once EndIfIdle gave the state up: reads end.
	ended bool
}

// Memory a decoding direction holds: its context, and while it decodes
// a block, the block's body and output.
const (
	BodyBytes = MaxBody + len(syncMarker)
	OutBytes  = MaxBlock
)

// ErrMemory is Read's error, final, where the budget has no room for
// what decoding the next deflate block holds.
var ErrMemory = errors.New("compress: no room to decode within the memory bound")

func NewReader(src io.Reader) *Reader { return &Reader{src: src} }

// NewBoundedReader is NewReader, what the reader holds counted in budget:
// a deflate block it has no room to decode is refused with ErrMemory.
func NewBoundedReader(src io.Reader, budget *Budget) *Reader {
	return &Reader{src: src, budget: budget}
}

// Buffered reports whether decoded data is waiting to be read.
func (r *Reader) Buffered() int { return len(r.out) }

func (r *Reader) fail(err error) error {
	r.err = err
	r.release()
	return r.err
}

// release gives back what a reader holds; it is done reading.
func (r *Reader) release() {
	r.dropBody()
	r.dropOut()
	r.ctx = nil
	r.unhold(&r.ctxHeld, WindowBytes)
}

// unhold gives back n bytes to the budget if held says it counts them.
func (r *Reader) unhold(held *bool, n int) {
	if *held {
		*held = false
		r.budget.release(n)
	}
}

// dropBody gives back the body buffer once its block is decoded.
func (r *Reader) dropBody() {
	if r.body != nil {
		bodies.Put(r.body)
		r.body = nil
	}
	r.unhold(&r.bodyHeld, BodyBytes)
}

// dropOut gives back the output buffer once its data is read.
func (r *Reader) dropOut() {
	if r.outBuf != nil {
		outs.Put(r.outBuf)
		r.outBuf = nil
	}
	r.out = nil
	r.unhold(&r.outHeld, OutBytes)
}

// hold has the budget count what decoding a deflate block holds, the
// context too at the first; it reports false where there is no room.
func (r *Reader) hold() bool {
	if r.budget == nil {
		return true
	}
	n := BodyBytes + OutBytes
	if !r.ctxHeld {
		n += WindowBytes
	}
	if !r.budget.reserveDecode(n) {
		return false
	}
	r.ctxHeld, r.bodyHeld, r.outHeld = true, true, true
	return true
}

var (
	outs      = sync.Pool{New: func() any { b := make([]byte, MaxBlock); return &b }}
	inflaters = sync.Pool{New: func() any { return new(inflater) }}
)

// ErrClosed is Read's error once Close was called: the reader has given
// up its state, and its source has the reason reading ended.
var ErrClosed = errors.New("compress: reader closed")

// EndIfIdle frees the reader's state if it is between blocks, where the
// caller knows no more raw data can come: once what was decoded is read,
// reads end with io.EOF.
func (r *Reader) EndIfIdle() {
	if r.phase != phaseHead || r.uvn != 0 || r.ended || r.closed || r.err != nil {
		return
	}
	r.ended = true
	r.dropBody()
	r.ctx = nil
	r.unhold(&r.ctxHeld, WindowBytes)
}

// Close frees the reader's buffers and ends reading, wherever it was in a
// block: every later Read returns ErrClosed.
func (r *Reader) Close() {
	r.closed = true
	r.release()
}

func (r *Reader) Read(p []byte) (int, error) {
	for {
		if len(r.out) > 0 {
			n := copy(p, r.out)
			r.out = r.out[n:]
			if len(r.out) == 0 {
				r.dropOut()
			}
			return n, nil
		}
		if r.closed {
			return 0, ErrClosed
		}
		if r.err != nil {
			return 0, r.err
		}
		if r.ended {
			return 0, io.EOF
		}
		if len(p) == 0 {
			return 0, nil
		}
		switch r.phase {
		case phaseHead:
			v, err := r.uvarint(true)
			if err != nil {
				return 0, err
			}
			if v < 2 || v > MaxBlock*2+1 {
				return 0, r.fail(corrupt("head"))
			}
			r.size = int(v / 2)
			if v&1 == 1 {
				r.phase, r.left = phasePlain, r.size
			} else {
				r.phase = phaseLength
			}
		case phaseLength:
			v, err := r.uvarint(false)
			if err != nil {
				return 0, err
			}
			if v < 1 || v > uint64(r.size+Slack) {
				return 0, r.fail(corrupt("length"))
			}
			if !r.hold() {
				return 0, r.fail(ErrMemory)
			}
			r.left, r.bodyN = int(v), 0
			r.body = bodies.Get().(*[]byte)
			r.phase = phaseBody
		case phaseBody:
			body := (*r.body)[:r.left]
			n, err := r.src.Read(body[r.bodyN:])
			r.bodyN += n
			if r.bodyN < len(body) {
				if err == io.EOF {
					return 0, r.fail(corrupt("truncated body"))
				}
				if err != nil {
					return 0, err
				}
				continue
			}
			if err := r.decode(append(body, syncMarker[:]...)); err != nil {
				return 0, err
			}
		case phasePlain:
			n, err := r.src.Read(p[:min(len(p), r.left)])
			r.left -= n
			if r.left == 0 {
				r.phase = phaseHead
			}
			if n > 0 {
				return n, nil
			}
			if err == io.EOF {
				return 0, r.fail(corrupt("plain truncated"))
			}
			return 0, err
		}
	}
}

func (r *Reader) decode(in []byte) error {
	if r.ctx == nil {
		r.ctx = new(window)
	}
	r.outBuf = outs.Get().(*[]byte)
	inf := inflaters.Get().(*inflater)
	out, err := inf.inflate(r.ctx, *r.outBuf, r.size, in)
	inflaters.Put(inf)
	r.dropBody()
	if err != nil {
		return r.fail(err)
	}
	r.ctx.add(out)
	r.out = out
	r.phase = phaseHead
	return nil
}

// uvarint reads a shortest-form uvarint of at most maxUvarintLen bytes a
// byte at a time; at a block boundary (first), io.EOF is the end of the
// stream.
func (r *Reader) uvarint(first bool) (uint64, error) {
	for {
		var b [1]byte
		n, err := r.src.Read(b[:])
		if n == 1 {
			if r.uvn == maxUvarintLen {
				return 0, r.fail(corrupt("uvarint long"))
			}
			r.uv[r.uvn] = b[0]
			r.uvn++
			if b[0] < 0x80 {
				if r.uvn > 1 && b[0] == 0 {
					return 0, r.fail(corrupt("uvarint form"))
				}
				v, _ := binary.Uvarint(r.uv[:r.uvn])
				r.uvn = 0
				return v, nil
			}
			continue
		}
		if err == io.EOF {
			if first && r.uvn == 0 {
				// The end of the stream: nothing more to decode.
				r.release()
				return 0, io.EOF
			}
			return 0, r.fail(corrupt("truncated uvarint"))
		}
		if err != nil {
			return 0, err
		}
	}
}
