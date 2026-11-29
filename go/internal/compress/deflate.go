package compress

import (
	"encoding/binary"
	"math/bits"
	"slices"
)

// deflater is a DEFLATE encoder of its own, small enough to keep one per
// compressing stream (about 170 KiB) and reset with a dictionary without
// allocating, so that an encoder can pass from one stream to another.
// It does lazy matching over hash chains, over a four-byte hash and short
// chains, or for a block asked to be fast, greedy matching over shorter
// ones, and chooses per block the smallest of a dynamic Huffman, fixed
// Huffman and stored encoding.
type deflater struct {
	win  [2 * Window]byte
	head [1 << hashBits]uint16
	prev [Window]uint16
	end  int // bytes of win in use

	toks   [maxTokens]uint32
	ntok   int
	litF   [maxLitCodes]uint16
	distF  [maxDistCodes]uint16
	out    bitOut
	scr    huffScratch
	litL   [maxLitCodes]uint8
	distL  [maxDistCodes]uint8
	litC   [maxLitCodes]uint16
	distC  [maxDistCodes]uint16
	clens  [maxLitCodes + maxDistCodes]uint8
	clSyms [maxLitCodes + maxDistCodes]uint16 // symbol | extra<<5
	nclSym int
}

const (
	hashBits  = 13
	maxTokens = 8192
	minMatch  = 3
	maxMatch  = 258
	// Lazy matching as zlib's level 6.
	goodLen  = 8
	maxLazy  = 16
	niceLen  = 128
	maxChain = 32
	tooFar   = 4096
	// The fast path takes each match as found, as zlib's fastest levels
	// do, walking at most fastChain candidates, stopping at a match of
	// fastNice bytes, and recording the positions inside a match only up
	// to fastInsert bytes: on 1 KiB JSON records about 2.5 times as fast
	// as lazy matching, for 10 to 12% more output.
	fastChain  = 4
	fastNice   = 16
	fastInsert = 8
	// hashLen bytes make a position's hash: three-byte matches are found
	// only where four bytes match, which costs tiny messages about 1%
	// and spares chains full of JSON's common three-byte strings.
	hashLen = 4
)

func (d *deflater) hash(p int) int {
	w := &d.win
	return int(binary.LittleEndian.Uint32(w[p:]) * 2654435761 >> (32 - hashBits))
}

// insert records position p in its hash chain and returns the previous
// position of the same hash, 0 for none. Position 0 is never a match.
func (d *deflater) insert(p int) int {
	h := d.hash(p)
	c := int(d.head[h])
	d.prev[p&(Window-1)] = uint16(c)
	d.head[h] = uint16(p)
	return c
}

// reset empties the context, or sets it to the last Window bytes of dict.
func (d *deflater) reset(dict []byte) {
	clear(d.head[:])
	clear(d.prev[:])
	if len(dict) > Window {
		dict = dict[len(dict)-Window:]
	}
	d.end = copy(d.win[:], dict)
	for p := 0; p+hashLen <= d.end; p++ {
		d.insert(p)
	}
}

// slide keeps the last Window bytes of the context at the start of win.
func (d *deflater) slide() {
	if d.end <= Window {
		return
	}
	n := d.end - Window
	copy(d.win[:], d.win[n:d.end])
	d.end = Window
	for i, v := range d.head {
		d.head[i] = uint16(max(int(v)-n, 0))
	}
	for i, v := range d.prev {
		d.prev[i] = uint16(max(int(v)-n, 0))
	}
}

// longest finds the longest match at p, better than best, from the chain
// starting at cand.
func (d *deflater) longest(p, cand, best int) (int, int) {
	chain := maxChain
	if best >= goodLen {
		chain >>= 2
	}
	return d.search(p, cand, best, chain, niceLen)
}

// search finds the longest match at p, better than best, walking at most
// chain candidates from cand and stopping at one of nice bytes.
func (d *deflater) search(p, cand, best, chain, nice int) (int, int) {
	w := &d.win
	limit := max(p-Window+1, 1)
	maxLen := min(maxMatch, d.end-p)
	nice = min(nice, maxLen)
	dist := 0
	for ; cand >= limit && chain > 0; chain-- {
		if best < maxLen && w[cand+best] == w[p+best] && w[cand] == w[p] && w[cand+1] == w[p+1] {
			l := 2
			// Eight bytes at a time, then one.
			for l+8 <= maxLen {
				x := binary.LittleEndian.Uint64(w[cand+l:]) ^ binary.LittleEndian.Uint64(w[p+l:])
				if x != 0 {
					l += bits.TrailingZeros64(x) >> 3
					goto done
				}
				l += 8
			}
			for l < maxLen && w[cand+l] == w[p+l] {
				l++
			}
		done:
			if l > best {
				best, dist = l, p-cand
				if l >= nice {
					break
				}
			}
		}
		next := int(d.prev[cand&(Window-1)])
		if next >= cand {
			break
		}
		cand = next
	}
	return best, dist
}

// appendBlock appends to dst the body of a deflate block of data, 1 to
// MaxBlock bytes, continuing the context, sync-flushed and without the
// final 00 00 FF FF; fast, with greedy matching.
func (d *deflater) appendBlock(dst, data []byte, fast bool) []byte {
	d.out.reset(dst)
	for len(data) > 0 {
		// At most Window bytes at a time; the context moves down only
		// once the window is full, so that a small block costs no slide.
		n := min(len(data), Window)
		if d.end+n > len(d.win) {
			d.slide()
		}
		n = copy(d.win[d.end:], data[:n])
		data = data[n:]
		start := d.end
		d.end += n
		if fast {
			d.compressFast(start)
		} else {
			d.compress(start)
		}
	}
	// The sync flush: an empty stored block, aligned.
	d.out.bits(0, 3)
	d.out.align()
	// The output is the caller's: the encoder, pooled, holds none of it.
	out := d.out.buf
	d.out.buf = nil
	return out
}

// compressFast tokenizes win[start:end] as compress does, but taking each
// match as found.
func (d *deflater) compressFast(start int) {
	w := &d.win
	end := d.end
	blockStart := start
	for p := start; p < end; {
		cand := 0
		if p+hashLen <= end {
			cand = d.insert(p)
		}
		l, dist := minMatch-1, 0
		if cand > 0 && p-cand < Window {
			l, dist = d.search(p, cand, minMatch-1, fastChain, fastNice)
			if l == minMatch && dist > tooFar {
				l = minMatch - 1
			}
		}
		if l >= minMatch {
			d.match(l, dist)
			if l <= fastInsert {
				for q := p + 1; q < p+l; q++ {
					if q+hashLen <= end {
						d.insert(q)
					}
				}
			}
			p += l
		} else {
			d.literal(w[p])
			p++
		}
		if d.ntok >= maxTokens-2 {
			d.flushBlock(w[blockStart:p])
			blockStart = p
		}
	}
	d.flushBlock(w[blockStart:end])
}

// compress tokenizes win[start:end], writing blocks as the tokens fill.
func (d *deflater) compress(start int) {
	w := &d.win
	end := d.end
	blockStart := start
	prevLen, prevDist := minMatch-1, 0
	pending := false
	for p := start; p < end; {
		cand := 0
		if p+hashLen <= end {
			cand = d.insert(p)
		}
		curLen, curDist := minMatch-1, 0
		if cand > 0 && prevLen < maxLazy && p-cand < Window {
			curLen, curDist = d.longest(p, cand, prevLen)
			if curLen == minMatch && curDist > tooFar {
				curLen = minMatch - 1
			}
		}
		if prevLen >= minMatch && curLen <= prevLen {
			d.match(prevLen, prevDist)
			stop := p - 1 + prevLen
			for q := p + 1; q < stop; q++ {
				if q+hashLen <= end {
					d.insert(q)
				}
			}
			p = stop
			pending, prevLen = false, minMatch-1
		} else {
			if pending {
				d.literal(w[p-1])
			}
			pending, prevLen, prevDist = true, curLen, curDist
			p++
		}
		if d.ntok >= maxTokens-2 {
			cut := p
			if pending {
				cut = p - 1
			}
			d.flushBlock(w[blockStart:cut])
			blockStart = cut
		}
	}
	if pending {
		d.literal(w[end-1])
	}
	d.flushBlock(w[blockStart:end])
}

func (d *deflater) literal(b byte) {
	d.toks[d.ntok] = uint32(b)
	d.ntok++
	d.litF[b]++
}

func (d *deflater) match(length, dist int) {
	d.toks[d.ntok] = 1<<31 | uint32(length-minMatch)<<16 | uint32(dist-1)
	d.ntok++
	d.litF[257+int(lengthCode[length-minMatch])]++
	d.distF[distCode(dist-1)]++
}

var lengthCode [maxMatch - minMatch + 1]uint8

func init() {
	for c := range 29 {
		for l := int(lenBase[c]); l < int(lenBase[c])+1<<lenExtra[c] && l <= maxMatch; l++ {
			lengthCode[l-minMatch] = uint8(c)
		}
	}
	// 258 has a code of its own.
	lengthCode[maxMatch-minMatch] = 28
}

func distCode(d int) int {
	if d < 4 {
		return d
	}
	n := bits.Len(uint(d)) - 1
	return 2*n + (d>>(n-1))&1
}

// flushBlock writes the tokens as one block, in the smallest of the three
// encodings, raw being the data they cover.
func (d *deflater) flushBlock(raw []byte) {
	if d.ntok == 0 {
		return
	}
	d.litF[256] = 1
	buildLengths(d.litF[:], d.litL[:], 15, &d.scr)
	buildLengths(d.distF[:], d.distL[:], 15, &d.scr)
	nlen := 257
	for i := maxLitCodes; i > 257; i-- {
		if d.litL[i-1] != 0 {
			nlen = i
			break
		}
	}
	ndist := 1
	for i := maxDistCodes; i > 1; i-- {
		if d.distL[i-1] != 0 {
			ndist = i
			break
		}
	}
	var clF [19]uint16
	var clL [19]uint8
	d.codeLengths(nlen, ndist, &clF)
	buildLengths(clF[:], clL[:], 7, &d.scr)
	ncl := 19
	for ncl > 4 && clL[clOrder[ncl-1]] == 0 {
		ncl--
	}
	extra := 0
	for i, f := range d.litF[257:nlen] {
		extra += int(f) * int(lenExtra[i])
	}
	for i, f := range d.distF[:ndist] {
		extra += int(f) * int(dstExtra[i])
	}
	dyn := 14 + 3*ncl + extra
	for i := range d.nclSym {
		s := d.clSyms[i] & 31
		dyn += int(clL[s]) + [3]int{2, 3, 7}[max(int(s)-16, 0)%3]*boolInt(s >= 16)
	}
	fix := extra
	for i, f := range d.litF[:nlen] {
		dyn += int(f) * int(d.litL[i])
		fix += int(f) * int(fixedLitLen(i))
	}
	for i, f := range d.distF[:ndist] {
		dyn += int(f) * int(d.distL[i])
		fix += int(f) * 5
	}
	stored := (len(raw)+65534)/65535*(32+3) + 8*len(raw) + 7
	switch {
	case stored <= dyn+3 && stored <= fix+3:
		for len(raw) > 0 {
			n := min(len(raw), 65535)
			d.out.bits(0, 3)
			d.out.align()
			d.out.buf = append(d.out.buf, byte(n), byte(n>>8), ^byte(n), ^byte(n>>8))
			d.out.buf = append(d.out.buf, raw[:n]...)
			raw = raw[n:]
		}
	case fix <= dyn:
		d.out.bits(1<<1, 3)
		d.writeTokens(fixedLitLens[:], fixedLitCodes[:], fixedDist[:], fixedDistCodes[:])
	default:
		d.out.bits(2<<1, 3)
		d.out.bits(uint64(nlen-257), 5)
		d.out.bits(uint64(ndist-1), 5)
		d.out.bits(uint64(ncl-4), 4)
		for i := range ncl {
			d.out.bits(uint64(clL[clOrder[i]]), 3)
		}
		var clC [19]uint16
		canonicalCodes(clL[:], clC[:])
		for i := range d.nclSym {
			s := d.clSyms[i] & 31
			d.out.bits(uint64(clC[s]), uint(clL[s]))
			switch s {
			case 16:
				d.out.bits(uint64(d.clSyms[i]>>5), 2)
			case 17:
				d.out.bits(uint64(d.clSyms[i]>>5), 3)
			case 18:
				d.out.bits(uint64(d.clSyms[i]>>5), 7)
			}
		}
		canonicalCodes(d.litL[:], d.litC[:])
		canonicalCodes(d.distL[:], d.distC[:])
		d.writeTokens(d.litL[:], d.litC[:], d.distL[:], d.distC[:])
	}
	d.ntok = 0
	clear(d.litF[:])
	clear(d.distF[:])
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func fixedLitLen(i int) uint8 {
	switch {
	case i < 144:
		return 8
	case i < 256:
		return 9
	case i < 280:
		return 7
	}
	return 8
}

var (
	fixedLitLens   [maxLitCodes]uint8
	fixedLitCodes  [maxLitCodes]uint16
	fixedDist      [maxDistCodes]uint8
	fixedDistCodes [maxDistCodes]uint16
)

func init() {
	var l [fixedLit288]uint8
	for i := range l {
		l[i] = fixedLitLen(i)
	}
	var c [fixedLit288]uint16
	canonicalCodes(l[:], c[:])
	copy(fixedLitLens[:], l[:])
	copy(fixedLitCodes[:], c[:])
	var dl [32]uint8
	for i := range dl {
		dl[i] = 5
	}
	var dc [32]uint16
	canonicalCodes(dl[:], dc[:])
	copy(fixedDist[:], dl[:])
	copy(fixedDistCodes[:], dc[:])
}

const fixedLit288 = 288

func (d *deflater) writeTokens(litL []uint8, litC []uint16, distL []uint8, distC []uint16) {
	o := &d.out
	for _, t := range d.toks[:d.ntok] {
		if t>>31 == 0 {
			o.bits(uint64(litC[t]), uint(litL[t]))
			continue
		}
		length := int(t>>16&0xff) + minMatch
		dist := int(t & 0x7fff)
		lc := lengthCode[length-minMatch]
		o.bits(uint64(litC[257+int(lc)]), uint(litL[257+int(lc)]))
		o.bits(uint64(length-int(lenBase[lc])), uint(lenExtra[lc]))
		dc := distCode(dist)
		o.bits(uint64(distC[dc]), uint(distL[dc]))
		o.bits(uint64(dist+1-int(dstBase[dc])), uint(dstExtra[dc]))
	}
	o.bits(uint64(litC[256]), uint(litL[256]))
}

// codeLengths run-length encodes the literal/length and distance code
// lengths into clSyms, counting the code-length symbols in f.
func (d *deflater) codeLengths(nlen, ndist int, f *[19]uint16) {
	l := d.clens[:0]
	l = append(l, d.litL[:nlen]...)
	l = append(l, d.distL[:ndist]...)
	d.nclSym = 0
	add := func(sym, extra int) {
		d.clSyms[d.nclSym] = uint16(sym | extra<<5)
		d.nclSym++
		f[sym]++
	}
	for i := 0; i < len(l); {
		v := l[i]
		run := 1
		for i+run < len(l) && l[i+run] == v {
			run++
		}
		i += run
		if v == 0 {
			for run >= 11 {
				n := min(run, 138)
				add(18, n-11)
				run -= n
			}
			if run >= 3 {
				add(17, run-3)
				run = 0
			}
		} else {
			add(int(v), 0)
			run--
			for run >= 3 {
				n := min(run, 6)
				add(16, n-3)
				run -= n
			}
		}
		for range run {
			add(int(v), 0)
		}
	}
}

// canonicalCodes gives the codes of lengths, bit-reversed for writing.
func canonicalCodes(lengths []uint8, codes []uint16) {
	var count [16]int
	for _, l := range lengths {
		count[l]++
	}
	count[0] = 0
	var next [16]int
	c := 0
	for l := 1; l < 16; l++ {
		c = (c + count[l-1]) << 1
		next[l] = c
	}
	for i, l := range lengths {
		if l != 0 {
			codes[i] = uint16(reverse(next[l], int(l)))
			next[l]++
		}
	}
}

type huffScratch struct {
	syms   [maxLitCodes]int
	weight [2 * maxLitCodes]int
	parent [2 * maxLitCodes]int
}

// buildLengths sets lengths for the symbols of freq: a complete code of at
// most maxBits, every used symbol coded. A lone symbol gets a partner, so
// that every code is complete.
func buildLengths(freq []uint16, lengths []uint8, maxBits int, s *huffScratch) {
	clear(lengths)
	syms := s.syms[:0]
	for i, f := range freq {
		if f > 0 {
			syms = append(syms, i)
		}
	}
	switch len(syms) {
	case 0:
		return
	case 1:
		lengths[syms[0]] = 1
		lengths[max(1-syms[0], 0)] = 1 // symbol 0 or 1, whichever is not it
		return
	}
	slices.SortFunc(syms, func(a, b int) int {
		if freq[a] != freq[b] {
			return int(freq[a]) - int(freq[b])
		}
		return a - b
	})
	n := len(syms)
	// Two queues: leaves in order, then internal nodes as made.
	for i, sym := range syms {
		s.weight[i] = int(freq[sym])
	}
	leaf, inner, next := 0, n, n
	pick := func() int {
		if leaf < n && (inner >= next || s.weight[leaf] <= s.weight[inner]) {
			leaf++
			return leaf - 1
		}
		inner++
		return inner - 1
	}
	for next < 2*n-1 {
		a, b := pick(), pick()
		s.weight[next] = s.weight[a] + s.weight[b]
		s.parent[a], s.parent[b] = next, next
		next++
	}
	// Depths, from the root down.
	depth := s.weight[:2*n-1] // reused: weights are no longer needed
	depth[2*n-2] = 0
	for i := 2*n - 3; i >= 0; i-- {
		depth[i] = depth[s.parent[i]] + 1
	}
	for i, sym := range syms {
		lengths[sym] = uint8(min(depth[i], maxBits))
	}
	// Past maxBits: lengthen the rarest codes until the code fits, then
	// shorten the most frequent of the longest until it is complete.
	full := 1 << maxBits
	kraft := 0
	for _, sym := range syms {
		kraft += full >> lengths[sym]
	}
	for kraft > full {
		for _, sym := range syms { // rarest first
			if int(lengths[sym]) < maxBits {
				kraft -= full >> (lengths[sym] + 1)
				lengths[sym]++
				break
			}
		}
	}
	for kraft < full {
		longest := 0
		for _, sym := range syms {
			longest = max(longest, int(lengths[sym]))
		}
		for i := n - 1; i >= 0; i-- { // most frequent first
			sym := syms[i]
			if int(lengths[sym]) == longest {
				kraft += full >> lengths[sym]
				lengths[sym]--
				break
			}
		}
	}
}

// bitOut writes bits least significant first.
type bitOut struct {
	buf  []byte
	acc  uint64
	nacc uint
}

func (w *bitOut) reset(dst []byte) { w.buf, w.acc, w.nacc = dst, 0, 0 }

func (w *bitOut) bits(v uint64, n uint) {
	w.acc |= v << w.nacc
	w.nacc += n
	for w.nacc >= 8 {
		w.buf = append(w.buf, byte(w.acc))
		w.acc >>= 8
		w.nacc -= 8
	}
}

func (w *bitOut) align() {
	if w.nacc > 0 {
		w.buf = append(w.buf, byte(w.acc))
		w.acc, w.nacc = 0, 0
	}
}
