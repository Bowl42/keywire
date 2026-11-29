package compress

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"testing"
)

const vectorsPath = "../../../testdata/vectors/compress/blocks.json"

// blockVector is one direction of a deflate stream: every implementation
// reading wire decodes data and then either reaches the end or, where
// refused is set, refuses the next block.
type blockVector struct {
	Name string `json:"name"`
	Wire string `json:"wire"`
	// Data is the data decoded, in hex, or for more than 4096 bytes its
	// SHA-256 and length.
	Data       string `json:"data,omitempty"`
	DataSHA256 string `json:"data_sha256,omitempty"`
	DataLen    int    `json:"data_len,omitempty"`
	Refused    bool   `json:"refused,omitempty"`
	// Why is the rule a refused stream breaks, as the Go decoder names it.
	Why string `json:"why,omitempty"`
}

type vectorFile struct {
	Description string        `json:"description"`
	Vectors     []blockVector `json:"vectors"`
}

// bitWriter writes DEFLATE bits, least significant first.
type bitWriter struct {
	out  []byte
	bits uint64
	n    uint
}

func (w *bitWriter) put(v uint64, n uint) {
	w.bits |= v << w.n
	w.n += n
	for w.n >= 8 {
		w.out = append(w.out, byte(w.bits))
		w.bits >>= 8
		w.n -= 8
	}
}

// putCode writes a Huffman code, most significant bit first.
func (w *bitWriter) putCode(code uint64, n uint) {
	w.put(uint64(reverse(int(code), int(n))), n)
}

func (w *bitWriter) align() {
	if w.n > 0 {
		w.put(0, 8-w.n)
	}
}

// syncFlush ends the body as a sync flush does, without the marker.
func (w *bitWriter) syncFlush() []byte {
	w.put(0, 3)
	w.align()
	return w.out
}

// canonical returns the codes of lengths.
func canonical(lengths []uint8) []uint64 {
	var count [16]int
	for _, l := range lengths {
		count[l]++
	}
	count[0] = 0
	var next [16]uint64
	code := uint64(0)
	for l := 1; l < 16; l++ {
		code = (code + uint64(count[l-1])) << 1
		next[l] = code
	}
	codes := make([]uint64, len(lengths))
	for i, l := range lengths {
		if l != 0 {
			codes[i] = next[l]
			next[l]++
		}
	}
	return codes
}

func fixedLengths() []uint8 {
	l := make([]uint8, 288)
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
	return l
}

// symbol is a literal (0-255), end of block (256), or a match.
type symbol struct {
	lit       int
	length    int
	dist      int
	rawLenSym int // a literal/length symbol written as it is, if > 0
	rawDist   int // a distance symbol written as it is, if > 0
}

func lit(s string) []symbol {
	var out []symbol
	for _, c := range []byte(s) {
		out = append(out, symbol{lit: int(c)})
	}
	return out
}

func match(length, dist int) symbol { return symbol{lit: -1, length: length, dist: dist} }

func lengthSym(n int) (int, uint64, uint) {
	for i := 28; i >= 0; i-- {
		if n >= int(lenBase[i]) {
			return 257 + i, uint64(n - int(lenBase[i])), uint(lenExtra[i])
		}
	}
	panic("length")
}

func distSym(d int) (int, uint64, uint) {
	for i := 29; i >= 0; i-- {
		if d >= int(dstBase[i]) {
			return i, uint64(d - int(dstBase[i])), uint(dstExtra[i])
		}
	}
	panic("dist")
}

func (w *bitWriter) symbols(syms []symbol, litLens, distLens []uint8) {
	lc, dc := canonical(litLens), canonical(distLens)
	for _, s := range syms {
		switch {
		case s.rawLenSym > 0:
			w.putCode(lc[s.rawLenSym], uint(litLens[s.rawLenSym]))
			if s.rawDist >= 0 && s.rawLenSym > 256 && s.rawLenSym < 286 {
				ls := s.rawLenSym - 257
				w.put(0, uint(lenExtra[ls]))
				w.putCode(dc[s.rawDist], uint(distLens[s.rawDist]))
			}
		case s.lit >= 0:
			w.putCode(lc[s.lit], uint(litLens[s.lit]))
		default:
			ls, le, ln := lengthSym(s.length)
			w.putCode(lc[ls], uint(litLens[ls]))
			w.put(le, ln)
			ds := s.rawDist
			var de uint64
			var dn uint
			if ds == 0 {
				ds, de, dn = distSym(s.dist)
			}
			w.putCode(dc[ds], uint(distLens[ds]))
			w.put(de, dn)
		}
	}
	w.putCode(lc[256], uint(litLens[256]))
}

// fixedBlock writes a fixed-Huffman block of syms.
func (w *bitWriter) fixedBlock(final bool, syms []symbol) {
	f := uint64(0)
	if final {
		f = 1
	}
	w.put(f|1<<1, 3)
	d := make([]uint8, 32)
	for i := range d {
		d[i] = 5
	}
	w.symbols(syms, fixedLengths(), d)
}

func (w *bitWriter) storedBlock(data []byte) {
	w.put(0, 3)
	w.align()
	n := len(data)
	w.out = append(w.out, byte(n), byte(n>>8), ^byte(n), ^byte(n>>8))
	w.out = append(w.out, data...)
}

// dynamicHeader writes a dynamic block header with every length sent
// as itself under a code-length code of 4-bit codes for 0 to 15. clens,
// if set, replaces the code-length code; pre, if set, is written as the
// code-length symbols instead of the lengths.
type dynHeader struct {
	nlen, ndist int
	lens        []uint8 // nlen + ndist
	clens       []uint8 // 19, in symbol order
	pre         [][2]int
}

func (w *bitWriter) dynamic(h dynHeader) {
	w.put(2<<1, 3)
	w.put(uint64(h.nlen-257), 5)
	w.put(uint64(h.ndist-1), 5)
	w.put(19-4, 4)
	clens := h.clens
	if clens == nil {
		clens = make([]uint8, 19)
		for i := range 16 {
			clens[i] = 4
		}
	}
	for _, s := range clOrder {
		w.put(uint64(clens[s]), 3)
	}
	cc := canonical(clens)
	if h.pre != nil {
		for _, p := range h.pre {
			w.putCode(cc[p[0]], uint(clens[p[0]]))
			switch p[0] {
			case 16:
				w.put(uint64(p[1]-3), 2)
			case 17:
				w.put(uint64(p[1]-3), 3)
			case 18:
				w.put(uint64(p[1]-11), 7)
			}
		}
		return
	}
	for _, l := range h.lens {
		w.putCode(cc[l], uint(clens[l]))
	}
}

func head(size int, plain bool) []byte {
	v := uint64(size) * 2
	if plain {
		v++
	}
	return binary.AppendUvarint(nil, v)
}

func deflateBlock(size int, body []byte) []byte {
	b := head(size, false)
	b = binary.AppendUvarint(b, uint64(len(body)))
	return append(b, body...)
}

func genVectors() []blockVector {
	r := rand.New(rand.NewPCG(7, 7))
	var vs []blockVector
	add := func(name, why string, wire, data []byte, refused bool) {
		v := blockVector{Name: name, Why: why, Wire: hex.EncodeToString(wire), Refused: refused}
		if len(data) > 4096 {
			sum := sha256.Sum256(data)
			v.DataSHA256, v.DataLen = hex.EncodeToString(sum[:]), len(data)
		} else {
			v.Data = hex.EncodeToString(data)
		}
		vs = append(vs, v)
	}
	ok := func(name string, wire, data []byte) { add(name, "", wire, data, false) }
	bad := func(name, why string, wire, data []byte) { add(name, why, wire, data, true) }

	ok("empty stream", nil, nil)
	ok("plain block", AppendPlain(nil, []byte("hello")), []byte("hello"))

	// Encoder output: one message, then many tiny ones sharing a context,
	// with plain blocks among them.
	{
		e := NewEncoder()
		var wire, data []byte
		for i := range 40 {
			m := fmt.Appendf(nil, `{"type":"delta","seq":%d,"text":"chunk %d of the stream"}`, i, i%7)
			if i%10 == 9 {
				wire = AppendPlain(wire, m)
			} else {
				wire, _ = e.AppendDeflate(wire, m)
			}
			data = append(data, m...)
			if i == 0 {
				ok("deflate block", wire, data)
			}
		}
		ok("deflate blocks sharing a context, plain blocks outside it", wire, data)
	}
	{
		e := NewEncoder()
		big := make([]byte, MaxBlock)
		for i := range big {
			big[i] = byte(r.Uint32())
		}
		wire, _ := e.AppendDeflate(nil, big)
		ok("largest block, incompressible", wire, big)
		e = NewEncoder()
		rep := bytes.Repeat([]byte("abcdefgh"), MaxBlock/8)
		wire, _ = e.AppendDeflate(nil, rep[:MaxBlock-1])
		wire2, _ := e.AppendDeflate(nil, rep)
		ok("largest blocks, compressible", append(wire, wire2...), append(rep[:MaxBlock-1:MaxBlock-1], rep...))
		ok("largest plain block", AppendPlain(nil, rep), rep)
	}

	// Hand-made bodies.
	fixed := func(syms []symbol) []byte {
		var w bitWriter
		w.fixedBlock(false, syms)
		return w.syncFlush()
	}
	ok("fixed block with a match", deflateBlock(9, fixed(append(lit("abc"), match(6, 3)))), []byte("abcabcabc"))
	{
		// A stored block, a fixed block, an empty stored block, a fixed
		// block, in one body.
		var w bitWriter
		w.storedBlock([]byte("ab"))
		w.fixedBlock(false, lit("cd"))
		w.storedBlock(nil)
		w.fixedBlock(false, append(lit("e"), match(4, 5)))
		ok("several DEFLATE blocks in one body", deflateBlock(9, w.syncFlush()), []byte("abcdeabcd"))
	}
	{
		// The context reaches exactly 32768 bytes back, across blocks:
		// "XYZ" then "abcdefgh" repeated, made of literals and matches.
		ctx := append([]byte("XYZ"), bytes.Repeat([]byte("abcdefgh"), Window/8)...)[:Window]
		part := func(from, to int) []byte {
			syms := lit(string(ctx[from:min(to, from+8)]))
			if from == 0 {
				syms = lit(string(ctx[:11]))
			}
			n := len(ctx[from:min(to, from+len(syms))])
			for at := from + n; at < to; {
				l := min(258, to-at)
				if l < 3 {
					syms = append(syms, lit(string(ctx[at:to]))...)
					break
				}
				syms = append(syms, match(l, 8))
				at += l
			}
			return deflateBlock(to-from, fixed(syms))
		}
		first, second := part(0, 30000), part(30000, Window)
		wire := append(append(append([]byte(nil), first...), second...), deflateBlock(3, fixed([]symbol{match(3, Window)}))...)
		ok("distance of 32768 into the context", wire, append(append([]byte(nil), ctx...), "XYZ"...))
		// One more byte of context: the start has left the window.
		pre := deflateBlock(1, fixed(lit("!")))
		wire = append(append(append(append([]byte(nil), first...), second...), pre...), deflateBlock(3, fixed([]symbol{match(3, Window)}))...)
		ok("distance of 32768 after the window moved", wire, append(append(append([]byte(nil), ctx...), '!'), "YZa"...))
		bad("distance one past the context", "distance", append(append([]byte(nil), first...), deflateBlock(3, fixed([]symbol{match(3, 30001)}))...), ctx[:30000])
	}
	{
		// Dynamic blocks: "ab" + end under a complete literal code of 3
		// symbols at lengths 1, 2, 2 and a distance code of one code of
		// length 1, or of none.
		lits := make([]uint8, 257)
		lits['a'], lits['b'], lits[256] = 2, 2, 1
		var w bitWriter
		w.dynamic(dynHeader{nlen: 257, ndist: 1, lens: append(append([]uint8(nil), lits...), 1)})
		w.symbols(lit("ab"), lits, []uint8{1})
		ok("dynamic block, single distance code of length 1", deflateBlock(2, w.syncFlush()), []byte("ab"))
		w = bitWriter{}
		w.dynamic(dynHeader{nlen: 257, ndist: 1, lens: append(append([]uint8(nil), lits...), 0)})
		w.symbols(lit("ab"), lits, []uint8{0})
		ok("dynamic block, no distance codes", deflateBlock(2, w.syncFlush()), []byte("ab"))
		// A match where the distance code has no codes.
		lm := make([]uint8, 258)
		lm['a'], lm[256], lm[257] = 1, 2, 2
		w = bitWriter{}
		w.dynamic(dynHeader{nlen: 258, ndist: 1, lens: append(append([]uint8(nil), lm...), 0)})
		w.putCode(0, 1) // 'a'
		w.putCode(3, 2) // 257: length 3
		w.put(0, 8)
		bad("match with no distance codes", "distance symbol", deflateBlock(4, w.syncFlush()), nil)
		// Only the end of block, a single literal/length code of length 1.
		only := make([]uint8, 257)
		only[256] = 1
		w = bitWriter{}
		w.dynamic(dynHeader{nlen: 257, ndist: 1, lens: append(append([]uint8(nil), only...), 0)})
		w.putCode(0, 1)
		w.storedBlock([]byte("z"))
		ok("dynamic block, single literal/length code of length 1", deflateBlock(1, w.syncFlush()), []byte("z"))

		// Refused code lengths.
		over := append([]uint8(nil), lits...)
		over['c'] = 1 // 1/2 + 1/4 + 1/4 + 1/2: over-subscribed
		w = bitWriter{}
		w.dynamic(dynHeader{nlen: 257, ndist: 1, lens: append(over, 1)})
		bad("over-subscribed literal/length code", "literal/length code", deflateBlock(2, w.syncFlush()), nil)
		inc := make([]uint8, 257)
		inc['a'], inc[256] = 2, 2
		w = bitWriter{}
		w.dynamic(dynHeader{nlen: 257, ndist: 1, lens: append(inc, 1)})
		bad("incomplete literal/length code", "literal/length code", deflateBlock(1, w.syncFlush()), nil)
		w = bitWriter{}
		w.dynamic(dynHeader{nlen: 257, ndist: 2, lens: append(append([]uint8(nil), lits...), 2, 2)})
		bad("incomplete distance code of two codes", "distance code", deflateBlock(2, w.syncFlush()), nil)
		w = bitWriter{}
		w.dynamic(dynHeader{nlen: 257, ndist: 2, lens: append(append([]uint8(nil), lits...), 1, 1, 1)[:259]})
		w.symbols(lit("ab"), lits, []uint8{1, 1})
		ok("dynamic block, complete distance code", deflateBlock(2, w.syncFlush()), []byte("ab"))
		noEnd := make([]uint8, 257)
		noEnd['a'], noEnd['b'] = 1, 1
		w = bitWriter{}
		w.dynamic(dynHeader{nlen: 257, ndist: 1, lens: append(noEnd, 1)})
		bad("no code for the end of block", "no end of block", deflateBlock(2, w.syncFlush()), nil)
		cl := make([]uint8, 19)
		for i := range 15 {
			cl[i] = 4
		}
		w = bitWriter{}
		w.dynamic(dynHeader{nlen: 257, ndist: 1, lens: append(append([]uint8(nil), lits...), 1), clens: cl})
		bad("incomplete code-length code", "code-length code", deflateBlock(2, w.syncFlush()), nil)
		rc := make([]uint8, 19)
		for i := range 16 {
			rc[i] = 5
		}
		rc[16], rc[17], rc[18] = 3, 3, 3 // 16/32 + 3/8 + ... = over
		w = bitWriter{}
		w.dynamic(dynHeader{nlen: 257, ndist: 1, lens: append(append([]uint8(nil), lits...), 1), clens: rc})
		bad("over-subscribed code-length code", "code-length code", deflateBlock(2, w.syncFlush()), nil)
		// Repeats: 16 first, and one running past HLIT + HDIST.
		rp := make([]uint8, 19)
		for i := range 16 {
			rp[i] = 5
		}
		rp[16], rp[17], rp[18] = 4, 4, 3 // 16/32 + 2/16 + 1/8 + ... complete? 0.5+0.125+0.125=0.75
		rp[0], rp[1], rp[2], rp[3], rp[4], rp[5], rp[6], rp[7] = 4, 4, 4, 4, 4, 4, 4, 4
		// lengths: 8 of 4 bits (0.5), 8 of 5 bits (0.25), 16,17 of 4 (0.125), 18 of 3 (0.125): complete.
		w = bitWriter{}
		w.dynamic(dynHeader{nlen: 257, ndist: 1, clens: rp, pre: [][2]int{{18, 97}, {2, 0}, {2, 0}, {18, 138}, {18, 19}, {1, 0}, {1, 0}}})
		w.symbols(lit("ab"), lits, []uint8{1})
		ok("dynamic block, lengths with repeats", deflateBlock(2, w.syncFlush()), []byte("ab"))
		w = bitWriter{}
		w.dynamic(dynHeader{nlen: 257, ndist: 1, clens: rp, pre: [][2]int{{16, 3}}})
		bad("repeat with no previous length", "repeat first", deflateBlock(1, w.syncFlush()), nil)
		w = bitWriter{}
		w.dynamic(dynHeader{nlen: 257, ndist: 1, clens: rp, pre: [][2]int{{18, 138}, {18, 121}}})
		bad("repeat past the lengths", "repeat overrun", deflateBlock(1, w.syncFlush()), nil)
		for _, hl := range []int{287, 288} {
			w = bitWriter{}
			w.put(2<<1, 3)
			w.put(uint64(hl-257), 5)
			w.put(0, 5)
			w.put(15, 4)
			bad(fmt.Sprintf("HLIT %d", hl), "hlit hdist", deflateBlock(1, w.syncFlush()), nil)
		}
		for _, hd := range []int{31, 32} {
			w = bitWriter{}
			w.put(2<<1, 3)
			w.put(0, 5)
			w.put(uint64(hd-1), 5)
			w.put(15, 4)
			bad(fmt.Sprintf("HDIST %d", hd), "hlit hdist", deflateBlock(1, w.syncFlush()), nil)
		}
	}

	// Refusals of the framing.
	good := AppendPlain(nil, []byte("ok"))
	bad("size 0", "head", []byte{0x01, 0x00}, nil)
	bad("size 0, deflate", "head", []byte{0x00, 0x01, 0x03}, nil)
	bad("size 65537", "head", append(head(MaxBlock+1, true), "abc"...), nil)
	bad("head not in shortest form", "uvarint form", []byte{0x83, 0x00, 'x'}, nil)
	bad("head of four bytes", "uvarint long", []byte{0x81, 0x80, 0x80, 0x00}, nil)
	bad("length 0", "length", append(head(1, false), 0x00), nil)
	bad("length not in shortest form", "uvarint form", append(head(1, false), 0x81, 0x00), nil)
	bad("length past size + 1024", "length", append(append(head(1, false), binary.AppendUvarint(nil, 1026)...), make([]byte, 1026)...), nil)
	{
		// A length of exactly size + 1024 is taken: a fixed block of "x"
		// after 1023 empty stored blocks... is not that long; pad with
		// empty stored blocks instead.
		var w bitWriter
		w.fixedBlock(false, lit("x"))
		for len(w.out) < 1+Slack-5 {
			w.storedBlock(nil)
		}
		body := w.syncFlush()
		if len(body) <= 1+Slack {
			ok("long body within size + 1024", append(append([]byte(nil), good...), deflateBlock(1, body)...), []byte("okx"))
		}
	}
	bad("truncated head", "truncated uvarint", append(append([]byte(nil), good...), 0x80), []byte("ok"))
	bad("truncated plain data", "plain truncated", append(append([]byte(nil), good...), append(head(3, true), 'a')...), []byte("oka"))
	bad("truncated body", "truncated body", append(append([]byte(nil), good...), deflateBlock(3, fixed(lit("abc")))[:4]...), []byte("ok"))
	bad("stream ends after a length", "truncated body", append(head(3, false), 0x05), nil)

	// Refusals of the DEFLATE data.
	{
		var w bitWriter
		w.fixedBlock(true, lit("a"))
		bad("BFINAL set", "bfinal", deflateBlock(1, w.syncFlush()), nil)
		w = bitWriter{}
		w.put(3<<1, 3)
		bad("block type 3", "block type", deflateBlock(1, w.syncFlush()), nil)
		w = bitWriter{}
		w.storedBlock([]byte("a"))
		body := w.syncFlush()
		body[2] ^= 1 // NLEN
		bad("stored LEN and NLEN disagree", "nlen", deflateBlock(1, body), nil)
		w = bitWriter{}
		w.fixedBlock(false, lit("a"))
		w.put(0, 3)
		w.put(1, 8-w.n) // a padding bit set: ignored, as RFC 1951 has it
		ok("stored block padding not zero, ignored", deflateBlock(1, w.out), []byte("a"))
		bad("output shorter than size", "size", deflateBlock(3, fixed(lit("ab"))), nil)
		bad("output longer than size", "literal past size", deflateBlock(1, fixed(lit("ab"))), nil)
		bad("match past size", "distance", deflateBlock(4, fixed(append(lit("ab"), match(3, 2)))), nil)
		bad("distance before the context", "distance", deflateBlock(4, fixed(append(lit("a"), match(3, 2)))), nil)
		bad("distance into a plain block", "distance", append(AppendPlain(nil, []byte("abc")), deflateBlock(3, fixed([]symbol{match(3, 3)}))...), []byte("abc"))
		bad("literal/length symbol 286", "length symbol", deflateBlock(1, fixed([]symbol{{rawLenSym: 286, rawDist: -1}})), nil)
		bad("literal/length symbol 287", "length symbol", deflateBlock(1, fixed([]symbol{{rawLenSym: 287, rawDist: -1}})), nil)
		bad("distance symbol 30", "distance symbol", deflateBlock(4, fixed(append(lit("a"), symbol{lit: -1, length: 3, rawDist: 30}))), nil)
		bad("distance symbol 31", "distance symbol", deflateBlock(4, fixed(append(lit("a"), symbol{lit: -1, length: 3, rawDist: 31}))), nil)
		w = bitWriter{}
		w.fixedBlock(false, lit("a"))
		w.put(0, 3)
		w.align()
		w.out = append(w.out, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00) // marker sent, then more
		bad("bytes after the end", "nlen", deflateBlock(1, w.out), nil)
		w = bitWriter{}
		w.fixedBlock(false, lit("a"))
		w.storedBlock(nil)
		w.put(0, 3)
		w.align()
		ok("an empty stored block before the end", deflateBlock(1, w.out), []byte("a"))
	}
	return vs
}

func decodeAll(wire []byte) ([]byte, error) {
	r := NewReader(bytes.NewReader(wire))
	var out []byte
	buf := make([]byte, 1000)
	for {
		n, err := r.Read(buf)
		out = append(out, buf[:n]...)
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
	}
}

func TestVectors(t *testing.T) {
	vs := genVectors()
	if os.Getenv("KEYWIRE_WRITE_VECTORS") != "" {
		b, err := json.MarshalIndent(vectorFile{
			Description: "Deflate stream blocks (spec/compression.md), hex. Reading wire decodes data; then the stream ends, or, where refused, the next block is refused.",
			Vectors:     vs,
		}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll("../../../testdata/vectors/compress", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorsPath, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var f vectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) != len(vs) {
		t.Errorf("file has %d vectors, generator %d: KEYWIRE_WRITE_VECTORS=1", len(f.Vectors), len(vs))
	}
	for _, v := range f.Vectors {
		wire, _ := hex.DecodeString(v.Wire)
		got, err := decodeAll(wire)
		var why string
		if ce := (*CorruptError)(nil); errors.As(err, &ce) {
			why = ce.Why
		}
		if why != v.Why {
			t.Errorf("%s: refused for %q, want %q", v.Name, why, v.Why)
		}
		if v.DataSHA256 != "" {
			sum := sha256.Sum256(got)
			if hex.EncodeToString(sum[:]) != v.DataSHA256 || len(got) != v.DataLen {
				t.Errorf("%s: data %d bytes, want %d", v.Name, len(got), v.DataLen)
			}
		} else if want, _ := hex.DecodeString(v.Data); !bytes.Equal(got, want) {
			t.Errorf("%s: data %d bytes, want %d", v.Name, len(got), len(want))
		}
		if v.Refused != (err != nil) || err != nil && !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: err %v, refused %v", v.Name, err, v.Refused)
		}
	}
}
