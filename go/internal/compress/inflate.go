// Package compress implements the deflate stream encoding of
// spec/compression.md: blocks of at most 64 KiB, each deflated with a sync
// flush in a context per stream direction, decoded strictly by an inflater
// of its own so that every implementation takes and refuses the same
// blocks.
package compress

import "errors"

// ErrCorrupt is every refusal of a block: errors.Is matches each
// *CorruptError.
var ErrCorrupt = errors.New("compress: malformed block")

// CorruptError names the rule a refused block breaks, as the shared
// vectors do.
type CorruptError struct{ Why string }

func (e *CorruptError) Error() string        { return "compress: malformed block: " + e.Why }
func (e *CorruptError) Is(target error) bool { return target == ErrCorrupt }

func corrupt(why string) error { return &CorruptError{Why: why} }

const (
	// MaxBlock is the most data one block carries.
	MaxBlock = 65536
	// Slack is how much longer than its data a deflate body may be.
	Slack = 1024
	// Window is the context: the most a back-reference reaches.
	Window = 32768
	// maxUvarint bounds the head (MaxBlock*2+1) and length uvarints.
	maxUvarintLen = 3
	// MaxBody is the longest deflate body.
	MaxBody = MaxBlock + Slack
)

// syncMarker ends every deflate body on the wire after it is stripped.
var syncMarker = [4]byte{0x00, 0x00, 0xff, 0xff}

const (
	maxLitCodes  = 286
	maxDistCodes = 30
	fixedLit     = 288
	maxBits      = 15
	// fastBits is the width of the lookup table; longer codes are
	// decoded bit by bit.
	fastBits = 9
)

type huffman struct {
	count  [maxBits + 1]uint16
	symbol [fixedLit]uint16
	// fast maps the next fastBits input bits to symbol<<4 | length, or 0
	// where no code of at most fastBits bits matches.
	fast [1 << fastBits]uint16
	// empty is set when the code has no codes at all.
	empty bool
}

// construct builds h from code lengths. It returns 0 for a complete code
// (or one with no codes), a positive count of missing codes for an
// incomplete one, and a negative number for an over-subscribed one.
func (h *huffman) construct(lengths []uint8) int {
	h.count = [maxBits + 1]uint16{}
	for _, l := range lengths {
		h.count[l]++
	}
	h.fast = [1 << fastBits]uint16{}
	h.empty = int(h.count[0]) == len(lengths)
	if h.empty {
		return 0
	}
	left := 1
	for l := 1; l <= maxBits; l++ {
		left <<= 1
		left -= int(h.count[l])
		if left < 0 {
			return left
		}
	}
	var offs [maxBits + 2]uint16
	for l := 1; l <= maxBits; l++ {
		offs[l+1] = offs[l] + h.count[l]
	}
	for sym, l := range lengths {
		if l != 0 {
			h.symbol[offs[l]] = uint16(sym)
			offs[l]++
		}
	}
	// Canonical codes, reversed into the bit order they are read in.
	code := 0
	idx := 0
	for l := 1; l <= fastBits; l++ {
		for range int(h.count[l]) {
			rev := reverse(code, l)
			entry := h.symbol[idx]<<4 | uint16(l)
			for r := rev; r < 1<<fastBits; r += 1 << l {
				h.fast[r] = entry
			}
			code++
			idx++
		}
		code <<= 1
	}
	return left
}

func reverse(code, n int) int {
	r := 0
	for range n {
		r = r<<1 | code&1
		code >>= 1
	}
	return r
}

var (
	lenBase  = [29]uint16{3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258}
	lenExtra = [29]uint8{0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0}
	dstBase  = [30]uint16{1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577}
	dstExtra = [30]uint8{0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13}
	clOrder  = [19]uint8{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15}
)

var fixedLitCode, fixedDistCode huffman

func init() {
	var l [fixedLit]uint8
	for i := range l {
		switch {
		case i < 144:
			l[i] = 8
		case i < 256:
			l[i] = 9
		case i < 280:
			l[i] = 7
		default:
			l[i] = 8
		}
	}
	fixedLitCode.construct(l[:])
	var d [maxDistCodes]uint8
	for i := range d {
		d[i] = 5
	}
	fixedDistCode.construct(d[:])
}

// inflater decodes one block. Its tables are large enough to be kept with
// the stream rather than made for every block.
type inflater struct {
	in     []byte
	pos    int
	bitbuf uint64
	bitcnt uint
	ctx    *window // the context
	out    []byte  // the block's output
	limit  int     // len(out) may not pass it
	lit    huffman
	dist   huffman
	lens   [maxLitCodes + maxDistCodes]uint8
}

// window is a direction's context: the last Window bytes its deflate
// blocks carried, in a ring.
type window struct {
	buf  [Window]byte
	head int // where the next byte goes
	n    int // bytes held, at most Window
}

// add appends a block's output to the context.
func (w *window) add(b []byte) {
	if len(b) >= Window {
		copy(w.buf[:], b[len(b)-Window:])
		w.head, w.n = 0, Window
		return
	}
	k := copy(w.buf[w.head:], b)
	copy(w.buf[:], b[k:])
	w.head = (w.head + len(b)) & (Window - 1)
	w.n = min(w.n+len(b), Window)
}

// inflate decodes in, a deflate body followed by the sync marker, into
// out, size bytes, with ctx the context. It returns ErrCorrupt unless
// every rule of spec/compression.md holds. ctx is left as it was.
func (f *inflater) inflate(ctx *window, out []byte, size int, in []byte) ([]byte, error) {
	out, err := f.run(ctx, out, size, in)
	f.in, f.out, f.ctx = nil, nil, nil
	return out, err
}

func (f *inflater) run(ctx *window, out []byte, size int, in []byte) ([]byte, error) {
	f.in, f.pos, f.bitbuf, f.bitcnt = in, 0, 0, 0
	f.ctx, f.out, f.limit = ctx, out[:0], size
	for {
		if f.pos == len(f.in) && f.bitcnt == 0 {
			// The input ended without the empty stored block at its end.
			return nil, corrupt("no end")
		}
		hdr, ok := f.bits(3)
		if !ok || hdr&1 != 0 {
			return nil, corrupt("bfinal")
		}
		var err error
		switch hdr >> 1 {
		case 0:
			var last bool
			last, err = f.stored()
			if err == nil && last {
				if len(f.out) != f.limit {
					return nil, corrupt("size")
				}
				return f.out, nil
			}
		case 1:
			err = f.codes(&fixedLitCode, &fixedDistCode)
		case 2:
			err = f.dynamic()
		default:
			return nil, corrupt("block type")
		}
		if err != nil {
			return nil, err
		}
	}
}

func (f *inflater) bits(n uint) (uint32, bool) {
	for f.bitcnt < n {
		if f.pos == len(f.in) {
			return 0, false
		}
		f.bitbuf |= uint64(f.in[f.pos]) << f.bitcnt
		f.pos++
		f.bitcnt += 8
	}
	v := uint32(f.bitbuf & (1<<n - 1))
	f.bitbuf >>= n
	f.bitcnt -= n
	return v, true
}

// stored copies a stored block and reports whether it was the empty one
// that ends the input.
func (f *inflater) stored() (bool, error) {
	// The bits aligning to a byte are ignored, as RFC 1951 has them;
	// whole bytes already taken into the bit buffer are given back.
	f.pos -= int(f.bitcnt >> 3)
	f.bitbuf, f.bitcnt = 0, 0
	if len(f.in)-f.pos < 4 {
		return false, corrupt("stored short")
	}
	n := int(f.in[f.pos]) | int(f.in[f.pos+1])<<8
	if f.in[f.pos+2] != ^f.in[f.pos] || f.in[f.pos+3] != ^f.in[f.pos+1] {
		return false, corrupt("nlen")
	}
	f.pos += 4
	if len(f.in)-f.pos < n || f.limit-len(f.out) < n {
		return false, corrupt("stored overrun")
	}
	f.out = append(f.out, f.in[f.pos:f.pos+n]...)
	f.pos += n
	return n == 0 && f.pos == len(f.in), nil
}

// decode reads one symbol of h.
func (f *inflater) decode(h *huffman) (int, bool) {
	if h.empty {
		return 0, false
	}
	// Fast path: enough bits buffered, or bufferable, for the table.
	for f.bitcnt < fastBits && f.pos < len(f.in) {
		f.bitbuf |= uint64(f.in[f.pos]) << f.bitcnt
		f.pos++
		f.bitcnt += 8
	}
	if f.bitcnt >= fastBits {
		if e := h.fast[f.bitbuf&(1<<fastBits-1)]; e != 0 {
			l := uint(e & 15)
			f.bitbuf >>= l
			f.bitcnt -= l
			return int(e >> 4), true
		}
	}
	// Slow path: canonical decoding, a bit at a time (puff).
	code, first, index := 0, 0, 0
	for l := 1; l <= maxBits; l++ {
		b, ok := f.bits(1)
		if !ok {
			return 0, false
		}
		code |= int(b)
		count := int(h.count[l])
		if code-count < first {
			return int(h.symbol[index+(code-first)]), true
		}
		index += count
		first += count
		first <<= 1
		code <<= 1
	}
	return 0, false
}

func (f *inflater) codes(lit, dist *huffman) error {
	for {
		sym, ok := f.decode(lit)
		if !ok {
			return corrupt("symbol")
		}
		switch {
		case sym < 256:
			if len(f.out) == f.limit {
				return corrupt("literal past size")
			}
			f.out = append(f.out, byte(sym))
		case sym == 256:
			return nil
		default:
			sym -= 257
			if sym >= 29 {
				return corrupt("length symbol")
			}
			e, ok := f.bits(uint(lenExtra[sym]))
			if !ok {
				return corrupt("extra bits")
			}
			n := int(lenBase[sym]) + int(e)
			ds, ok := f.decode(dist)
			if !ok || ds >= maxDistCodes {
				return corrupt("distance symbol")
			}
			e, ok = f.bits(uint(dstExtra[ds]))
			if !ok {
				return corrupt("extra bits")
			}
			d := int(dstBase[ds]) + int(e)
			// A distance reaches into the block's output, then the
			// context, never past it.
			if d > len(f.out)+f.ctx.n || f.limit-len(f.out) < n {
				return corrupt("distance")
			}
			from := len(f.out) - d
			switch {
			case from >= 0 && d >= n:
				f.out = append(f.out, f.out[from:from+n]...)
			case from >= 0:
				for i := range n {
					f.out = append(f.out, f.out[from+i])
				}
			default:
				// From the context, in at most two runs of the ring, then
				// from the output if the match runs on into it.
				k := min(n, -from)
				start := (f.ctx.head + from) & (Window - 1)
				first := min(k, Window-start)
				f.out = append(f.out, f.ctx.buf[start:start+first]...)
				f.out = append(f.out, f.ctx.buf[:k-first]...)
				for i := k; i < n; i++ {
					f.out = append(f.out, f.out[from+i])
				}
			}
		}
	}
}

func (f *inflater) dynamic() error {
	v, ok := f.bits(14)
	if !ok {
		return corrupt("header")
	}
	nlen := int(v&31) + 257
	ndist := int(v>>5&31) + 1
	ncode := int(v>>10) + 4
	if nlen > maxLitCodes || ndist > maxDistCodes {
		return corrupt("hlit hdist")
	}
	var cl [19]uint8
	for i := range ncode {
		b, ok := f.bits(3)
		if !ok {
			return corrupt("code lengths")
		}
		cl[clOrder[i]] = uint8(b)
	}
	// The code-length code must be complete.
	if f.lit.construct(cl[:]) != 0 {
		return corrupt("code-length code")
	}
	lens := f.lens[:nlen+ndist]
	for i := 0; i < len(lens); {
		sym, ok := f.decode(&f.lit)
		if !ok {
			return corrupt("code-length symbol")
		}
		if sym < 16 {
			lens[i] = uint8(sym)
			i++
			continue
		}
		var l uint8
		var rep uint32
		switch sym {
		case 16:
			if i == 0 {
				return corrupt("repeat first")
			}
			l = lens[i-1]
			rep, ok = f.bits(2)
			rep += 3
		case 17:
			rep, ok = f.bits(3)
			rep += 3
		default:
			rep, ok = f.bits(7)
			rep += 11
		}
		if !ok || i+int(rep) > len(lens) {
			return corrupt("repeat overrun")
		}
		for range rep {
			lens[i] = l
			i++
		}
	}
	if lens[256] == 0 {
		return corrupt("no end of block")
	}
	// Incomplete codes only as a single code of length 1 (or, for
	// distances, no codes at all).
	if r := f.lit.construct(lens[:nlen]); r != 0 && (r < 0 || nlen != int(f.lit.count[0]+f.lit.count[1])) {
		return corrupt("literal/length code")
	}
	if r := f.dist.construct(lens[nlen:]); r != 0 && (r < 0 || ndist != int(f.dist.count[0]+f.dist.count[1])) {
		return corrupt("distance code")
	}
	return f.codes(&f.lit, &f.dist)
}
