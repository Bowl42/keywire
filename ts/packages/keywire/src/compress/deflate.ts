// The DEFLATE encoder of keywire's deflate stream encoding (Go:
// internal/compress/deflate.go): lazy matching over hash chains of a
// four-byte hash (for a block asked to be fast, greedy matching over
// shorter ones), choosing per block the smallest of a dynamic Huffman, fixed
// Huffman and stored encoding. For the same messages, and the same resets,
// it writes exactly the bytes the Go encoder writes. It is small enough to
// keep one per compressing stream, and resets with a dictionary without
// allocating, so that an encoder can pass from one stream to another.

import { CL_ORDER, DIST_BASE, DIST_EXTRA, LEN_BASE, LEN_EXTRA, WINDOW } from "./inflate.ts";

const HASH_BITS = 13;
const MAX_TOKENS = 8192;
const MIN_MATCH = 3;
const MAX_MATCH = 258;
// Lazy matching as zlib's level 6.
const GOOD_LEN = 8;
const MAX_LAZY = 16;
const NICE_LEN = 128;
const MAX_CHAIN = 32;
// HASH_LEN bytes make a position's hash: three-byte matches are found only
// where four bytes match, which costs tiny messages about 1% and spares
// chains full of JSON's common three-byte strings.
const HASH_LEN = 4;
// The fast path takes each match as found, walking at most FAST_CHAIN
// candidates, stopping at a match of FAST_NICE bytes, and recording the
// positions inside a match only up to FAST_INSERT bytes, as Go's does.
const FAST_CHAIN = 4;
const FAST_NICE = 16;
const FAST_INSERT = 8;
const TOO_FAR = 4096;
const MAX_LIT_CODES = 286;
const MAX_DIST_CODES = 30;
const WMASK = WINDOW - 1;

const LENGTH_CODE = new Uint8Array(MAX_MATCH - MIN_MATCH + 1);
for (let c = 0; c < 29; c++) {
  for (let l = LEN_BASE[c]!; l < LEN_BASE[c]! + (1 << LEN_EXTRA[c]!) && l <= MAX_MATCH; l++)
    LENGTH_CODE[l - MIN_MATCH] = c;
}
// 258 has a code of its own.
LENGTH_CODE[MAX_MATCH - MIN_MATCH] = 28;

function distCode(d: number): number {
  if (d < 4) return d;
  const n = 31 - Math.clz32(d);
  return 2 * n + ((d >> (n - 1)) & 1);
}

function fixedLitLen(i: number): number {
  if (i < 144) return 8;
  if (i < 256) return 9;
  if (i < 280) return 7;
  return 8;
}

function reverse(code: number, n: number): number {
  let r = 0;
  for (let i = 0; i < n; i++) {
    r = (r << 1) | (code & 1);
    code >>= 1;
  }
  return r;
}

// canonicalCodes gives the codes of lengths, bit-reversed for writing.
function canonicalCodes(lengths: Uint8Array, codes: Uint16Array): void {
  const count = new Int32Array(16);
  for (const l of lengths) count[l]!++;
  count[0] = 0;
  const next = new Int32Array(16);
  let c = 0;
  for (let l = 1; l < 16; l++) {
    c = (c + count[l - 1]!) << 1;
    next[l] = c;
  }
  for (let i = 0; i < lengths.length; i++) {
    const l = lengths[i]!;
    if (l !== 0) codes[i] = reverse(next[l]!++, l);
  }
}

const FIXED_LIT_LENS = new Uint8Array(288);
for (let i = 0; i < 288; i++) FIXED_LIT_LENS[i] = fixedLitLen(i);
const FIXED_LIT_CODES = new Uint16Array(288);
canonicalCodes(FIXED_LIT_LENS, FIXED_LIT_CODES);
const FIXED_DIST_LENS = new Uint8Array(32).fill(5);
const FIXED_DIST_CODES = new Uint16Array(32);
canonicalCodes(FIXED_DIST_LENS, FIXED_DIST_CODES);

// Scratch shared by every encoder: encoding is synchronous, one block at a
// time.
const scratch = {
  syms: new Int32Array(MAX_LIT_CODES),
  weight: new Int32Array(2 * MAX_LIT_CODES),
  parent: new Int32Array(2 * MAX_LIT_CODES),
};

// buildLengths sets lengths for the symbols of freq: a complete code of at
// most maxBits, every used symbol coded. A lone symbol gets a partner, so
// that every code is complete.
function buildLengths(freq: Uint16Array, lengths: Uint8Array, maxBits: number): void {
  lengths.fill(0);
  let n = 0;
  const syms = scratch.syms;
  for (let i = 0; i < freq.length; i++) if (freq[i]! > 0) syms[n++] = i;
  if (n === 0) return;
  if (n === 1) {
    lengths[syms[0]!] = 1;
    lengths[Math.max(1 - syms[0]!, 0)] = 1;
    return;
  }
  const sorted = Array.from(syms.subarray(0, n)).sort((a, b) =>
    freq[a] !== freq[b] ? freq[a]! - freq[b]! : a - b,
  );
  const { weight, parent } = scratch;
  for (let i = 0; i < n; i++) weight[i] = freq[sorted[i]!]!;
  let leaf = 0;
  let inner = n;
  let next = n;
  const pick = (): number => {
    if (leaf < n && (inner >= next || weight[leaf]! <= weight[inner]!)) return leaf++;
    return inner++;
  };
  while (next < 2 * n - 1) {
    const a = pick();
    const b = pick();
    weight[next] = weight[a]! + weight[b]!;
    parent[a] = next;
    parent[b] = next;
    next++;
  }
  // Depths, from the root down; the weights are no longer needed.
  const depth = weight;
  depth[2 * n - 2] = 0;
  for (let i = 2 * n - 3; i >= 0; i--) depth[i] = depth[parent[i]!]! + 1;
  for (let i = 0; i < n; i++) lengths[sorted[i]!] = Math.min(depth[i]!, maxBits);
  // Past maxBits: lengthen the rarest codes until the code fits, then
  // shorten the most frequent of the longest until it is complete.
  const full = 1 << maxBits;
  let kraft = 0;
  for (let i = 0; i < n; i++) kraft += full >> lengths[sorted[i]!]!;
  while (kraft > full) {
    for (let i = 0; i < n; i++) {
      const sym = sorted[i]!;
      if (lengths[sym]! < maxBits) {
        kraft -= full >> (lengths[sym]! + 1);
        lengths[sym]!++;
        break;
      }
    }
  }
  while (kraft < full) {
    let longest = 0;
    for (let i = 0; i < n; i++) longest = Math.max(longest, lengths[sorted[i]!]!);
    for (let i = n - 1; i >= 0; i--) {
      const sym = sorted[i]!;
      if (lengths[sym] === longest) {
        kraft += full >> lengths[sym]!;
        lengths[sym]!--;
        break;
      }
    }
  }
}

// BitOut writes bits, least significant first, into a growable buffer.
class BitOut {
  buf = new Uint8Array(1 << 16);
  len = 0;
  #acc = 0;
  #n = 0;

  reset(): void {
    this.len = 0;
    this.#acc = 0;
    this.#n = 0;
  }

  #room(n: number): void {
    if (this.len + n <= this.buf.length) return;
    const b = new Uint8Array(Math.max(this.buf.length * 2, this.len + n));
    b.set(this.buf.subarray(0, this.len));
    this.buf = b;
  }

  // bits writes the low n bits of v, n at most 16.
  bits(v: number, n: number): void {
    this.#acc |= v << this.#n;
    this.#n += n;
    if (this.#n >= 8) {
      this.#room(3);
      while (this.#n >= 8) {
        this.buf[this.len++] = this.#acc & 0xff;
        this.#acc >>>= 8;
        this.#n -= 8;
      }
    }
  }

  align(): void {
    if (this.#n > 0) {
      this.#room(1);
      this.buf[this.len++] = this.#acc & 0xff;
      this.#acc = 0;
      this.#n = 0;
    }
  }

  bytes(b: Uint8Array): void {
    this.#room(b.length);
    this.buf.set(b, this.len);
    this.len += b.length;
  }
}

// One output buffer for every encoder: a block's body is copied out before
// the next is encoded.
const out = new BitOut();

// Deflater is one stream direction's encoder.
export class Deflater {
  readonly #win = new Uint8Array(2 * WINDOW);
  readonly #head = new Uint16Array(1 << HASH_BITS);
  readonly #prev = new Uint16Array(WINDOW);
  #end = 0;
  readonly #toks = new Uint32Array(MAX_TOKENS);
  #ntok = 0;
  readonly #litF = new Uint16Array(MAX_LIT_CODES);
  readonly #distF = new Uint16Array(MAX_DIST_CODES);
  readonly #litL = new Uint8Array(MAX_LIT_CODES);
  readonly #distL = new Uint8Array(MAX_DIST_CODES);
  readonly #litC = new Uint16Array(MAX_LIT_CODES);
  readonly #distC = new Uint16Array(MAX_DIST_CODES);
  readonly #clens = new Uint8Array(MAX_LIT_CODES + MAX_DIST_CODES);
  // symbol | extra << 5
  readonly #clSyms = new Uint16Array(MAX_LIT_CODES + MAX_DIST_CODES);
  #nclSym = 0;

  #hash(p: number): number {
    const w = this.#win;
    return (
      Math.imul(
        w[p]! | (w[p + 1]! << 8) | (w[p + 2]! << 16) | (w[p + 3]! << 24),
        2654435761 | 0,
      ) >>>
      (32 - HASH_BITS)
    );
  }

  // #insert records position p in its hash chain and returns the previous
  // position of the same hash, 0 for none. Position 0 is never a match.
  #insert(p: number): number {
    const h = this.#hash(p);
    const c = this.#head[h]!;
    this.#prev[p & WMASK] = c;
    this.#head[h] = p;
    return c;
  }

  // reset empties the context, or sets it to the last WINDOW bytes of dict.
  reset(dict?: Uint8Array): void {
    this.#head.fill(0);
    this.#prev.fill(0);
    this.#ntok = 0;
    this.#litF.fill(0);
    this.#distF.fill(0);
    let d = dict ?? new Uint8Array(0);
    if (d.length > WINDOW) d = d.subarray(d.length - WINDOW);
    this.#win.set(d);
    this.#end = d.length;
    for (let p = 0; p + HASH_LEN <= this.#end; p++) this.#insert(p);
  }

  // context is the last WINDOW bytes the encoder's blocks carried.
  context(): Uint8Array {
    return this.#win.slice(Math.max(0, this.#end - WINDOW), this.#end);
  }

  // #slide keeps the last WINDOW bytes of the context at the start of win.
  #slide(): void {
    if (this.#end <= WINDOW) return;
    const n = this.#end - WINDOW;
    this.#win.copyWithin(0, n, this.#end);
    this.#end = WINDOW;
    const head = this.#head;
    for (let i = 0; i < head.length; i++) head[i] = Math.max(head[i]! - n, 0);
    const prev = this.#prev;
    for (let i = 0; i < prev.length; i++) prev[i] = Math.max(prev[i]! - n, 0);
  }

  // #longest finds the longest match at p, better than best, from the
  // chain starting at cand; it returns length * 65536 + distance.
  #longest(p: number, cand: number, best: number): number {
    return this.#search(p, cand, best, best >= GOOD_LEN ? MAX_CHAIN >> 2 : MAX_CHAIN, NICE_LEN);
  }

  // #search finds the longest match at p, better than best, walking at
  // most chain candidates from cand and stopping at one of nice bytes.
  #search(p: number, cand: number, best: number, chain: number, nice: number): number {
    const w = this.#win;
    const limit = Math.max(p - WINDOW + 1, 1);
    const maxLen = Math.min(MAX_MATCH, this.#end - p);
    nice = Math.min(nice, maxLen);
    let dist = 0;
    for (; cand >= limit && chain > 0; chain--) {
      if (
        best < maxLen &&
        w[cand + best] === w[p + best] &&
        w[cand] === w[p] &&
        w[cand + 1] === w[p + 1]
      ) {
        let l = 2;
        while (l < maxLen && w[cand + l] === w[p + l]) l++;
        if (l > best) {
          best = l;
          dist = p - cand;
          if (l >= nice) break;
        }
      }
      const next = this.#prev[cand & WMASK]!;
      if (next >= cand) break;
      cand = next;
    }
    return best * 65536 + dist;
  }

  // block returns the body of a deflate block of data, 1 to 65536 bytes,
  // continuing the context, sync-flushed and without the final 00 00 FF FF.
  // The body is valid until the next block of any encoder.
  block(data: Uint8Array, fast = false): Uint8Array {
    out.reset();
    for (let off = 0; off < data.length; ) {
      // At most WINDOW bytes at a time; the context moves down only once
      // the window is full, so that a small block costs no slide.
      const n = Math.min(data.length - off, WINDOW);
      if (this.#end + n > this.#win.length) this.#slide();
      this.#win.set(data.subarray(off, off + n), this.#end);
      off += n;
      const start = this.#end;
      this.#end += n;
      if (fast) this.#compressFast(start);
      else this.#compress(start);
    }
    // The sync flush: an empty stored block, aligned.
    out.bits(0, 3);
    out.align();
    return out.buf.subarray(0, out.len);
  }

  // #compressFast tokenizes win[start, end) as #compress does, but taking
  // each match as found.
  #compressFast(start: number): void {
    const w = this.#win;
    const end = this.#end;
    let blockStart = start;
    for (let p = start; p < end; ) {
      let cand = 0;
      if (p + HASH_LEN <= end) cand = this.#insert(p);
      let l = MIN_MATCH - 1;
      let dist = 0;
      if (cand > 0 && p - cand < WINDOW) {
        const m = this.#search(p, cand, MIN_MATCH - 1, FAST_CHAIN, FAST_NICE);
        l = Math.floor(m / 65536);
        dist = m % 65536;
        if (l === MIN_MATCH && dist > TOO_FAR) l = MIN_MATCH - 1;
      }
      if (l >= MIN_MATCH) {
        this.#match(l, dist);
        if (l <= FAST_INSERT)
          for (let q = p + 1; q < p + l; q++) if (q + HASH_LEN <= end) this.#insert(q);
        p += l;
      } else {
        this.#literal(w[p]!);
        p++;
      }
      if (this.#ntok >= MAX_TOKENS - 2) {
        this.#flushBlock(w.subarray(blockStart, p));
        blockStart = p;
      }
    }
    this.#flushBlock(w.subarray(blockStart, end));
  }

  // #compress tokenizes win[start, end), writing blocks as tokens fill.
  #compress(start: number): void {
    const w = this.#win;
    const end = this.#end;
    let blockStart = start;
    let prevLen = MIN_MATCH - 1;
    let prevDist = 0;
    let pending = false;
    for (let p = start; p < end; ) {
      let cand = 0;
      if (p + HASH_LEN <= end) cand = this.#insert(p);
      let curLen = MIN_MATCH - 1;
      let curDist = 0;
      if (cand > 0 && prevLen < MAX_LAZY && p - cand < WINDOW) {
        const m = this.#longest(p, cand, prevLen);
        curLen = Math.floor(m / 65536);
        curDist = m % 65536;
        if (curLen === MIN_MATCH && curDist > TOO_FAR) curLen = MIN_MATCH - 1;
      }
      if (prevLen >= MIN_MATCH && curLen <= prevLen) {
        this.#match(prevLen, prevDist);
        const stop = p - 1 + prevLen;
        for (let q = p + 1; q < stop; q++) if (q + HASH_LEN <= end) this.#insert(q);
        p = stop;
        pending = false;
        prevLen = MIN_MATCH - 1;
      } else {
        if (pending) this.#literal(w[p - 1]!);
        pending = true;
        prevLen = curLen;
        prevDist = curDist;
        p++;
      }
      if (this.#ntok >= MAX_TOKENS - 2) {
        const cut = pending ? p - 1 : p;
        this.#flushBlock(w.subarray(blockStart, cut));
        blockStart = cut;
      }
    }
    if (pending) this.#literal(w[end - 1]!);
    this.#flushBlock(w.subarray(blockStart, end));
  }

  #literal(b: number): void {
    this.#toks[this.#ntok++] = b;
    this.#litF[b]!++;
  }

  #match(length: number, dist: number): void {
    this.#toks[this.#ntok++] = (0x80000000 | ((length - MIN_MATCH) << 16) | (dist - 1)) >>> 0;
    this.#litF[257 + LENGTH_CODE[length - MIN_MATCH]!]!++;
    this.#distF[distCode(dist - 1)]!++;
  }

  // #flushBlock writes the tokens as one block, in the smallest of the
  // three encodings, raw being the data they cover.
  #flushBlock(raw: Uint8Array): void {
    if (this.#ntok === 0) return;
    const litF = this.#litF;
    const distF = this.#distF;
    const litL = this.#litL;
    const distL = this.#distL;
    litF[256] = 1;
    buildLengths(litF, litL, 15);
    buildLengths(distF, distL, 15);
    let nlen = 257;
    for (let i = MAX_LIT_CODES; i > 257; i--) {
      if (litL[i - 1] !== 0) {
        nlen = i;
        break;
      }
    }
    let ndist = 1;
    for (let i = MAX_DIST_CODES; i > 1; i--) {
      if (distL[i - 1] !== 0) {
        ndist = i;
        break;
      }
    }
    const clF = new Uint16Array(19);
    const clL = new Uint8Array(19);
    this.#codeLengths(nlen, ndist, clF);
    buildLengths(clF, clL, 7);
    let ncl = 19;
    while (ncl > 4 && clL[CL_ORDER[ncl - 1]!] === 0) ncl--;
    let extra = 0;
    for (let i = 0; i < nlen - 257; i++) extra += litF[257 + i]! * LEN_EXTRA[i]!;
    for (let i = 0; i < ndist; i++) extra += distF[i]! * DIST_EXTRA[i]!;
    let dyn = 14 + 3 * ncl + extra;
    for (let i = 0; i < this.#nclSym; i++) {
      const s = this.#clSyms[i]! & 31;
      dyn += clL[s]! + (s === 16 ? 2 : s === 17 ? 3 : s === 18 ? 7 : 0);
    }
    let fix = extra;
    for (let i = 0; i < nlen; i++) {
      dyn += litF[i]! * litL[i]!;
      fix += litF[i]! * fixedLitLen(i);
    }
    for (let i = 0; i < ndist; i++) {
      dyn += distF[i]! * distL[i]!;
      fix += distF[i]! * 5;
    }
    const stored = Math.floor((raw.length + 65534) / 65535) * (32 + 3) + 8 * raw.length + 7;
    if (stored <= dyn + 3 && stored <= fix + 3) {
      for (let off = 0; off < raw.length; ) {
        const n = Math.min(raw.length - off, 65535);
        out.bits(0, 3);
        out.align();
        out.bytes(Uint8Array.of(n & 0xff, n >> 8, ~n & 0xff, (~n >> 8) & 0xff));
        out.bytes(raw.subarray(off, off + n));
        off += n;
      }
    } else if (fix <= dyn) {
      out.bits(1 << 1, 3);
      this.#writeTokens(FIXED_LIT_LENS, FIXED_LIT_CODES, FIXED_DIST_LENS, FIXED_DIST_CODES);
    } else {
      out.bits(2 << 1, 3);
      out.bits(nlen - 257, 5);
      out.bits(ndist - 1, 5);
      out.bits(ncl - 4, 4);
      for (let i = 0; i < ncl; i++) out.bits(clL[CL_ORDER[i]!]!, 3);
      const clC = new Uint16Array(19);
      canonicalCodes(clL, clC);
      for (let i = 0; i < this.#nclSym; i++) {
        const v = this.#clSyms[i]!;
        const s = v & 31;
        out.bits(clC[s]!, clL[s]!);
        if (s === 16) out.bits(v >> 5, 2);
        else if (s === 17) out.bits(v >> 5, 3);
        else if (s === 18) out.bits(v >> 5, 7);
      }
      canonicalCodes(litL, this.#litC);
      canonicalCodes(distL, this.#distC);
      this.#writeTokens(litL, this.#litC, distL, this.#distC);
    }
    this.#ntok = 0;
    litF.fill(0);
    distF.fill(0);
  }

  #writeTokens(litL: Uint8Array, litC: Uint16Array, distL: Uint8Array, distC: Uint16Array): void {
    const toks = this.#toks;
    for (let i = 0; i < this.#ntok; i++) {
      const t = toks[i]!;
      if (t >>> 31 === 0) {
        out.bits(litC[t]!, litL[t]!);
        continue;
      }
      const length = ((t >>> 16) & 0xff) + MIN_MATCH;
      const dist = t & 0x7fff;
      const lc = LENGTH_CODE[length - MIN_MATCH]!;
      out.bits(litC[257 + lc]!, litL[257 + lc]!);
      out.bits(length - LEN_BASE[lc]!, LEN_EXTRA[lc]!);
      const dc = distCode(dist);
      out.bits(distC[dc]!, distL[dc]!);
      out.bits(dist + 1 - DIST_BASE[dc]!, DIST_EXTRA[dc]!);
    }
    out.bits(litC[256]!, litL[256]!);
  }

  // #codeLengths run-length encodes the literal/length and distance code
  // lengths into clSyms, counting the code-length symbols in f.
  #codeLengths(nlen: number, ndist: number, f: Uint16Array): void {
    const l = this.#clens;
    l.set(this.#litL.subarray(0, nlen));
    l.set(this.#distL.subarray(0, ndist), nlen);
    const total = nlen + ndist;
    this.#nclSym = 0;
    const add = (sym: number, extra: number) => {
      this.#clSyms[this.#nclSym++] = sym | (extra << 5);
      f[sym]!++;
    };
    for (let i = 0; i < total; ) {
      const v = l[i]!;
      let run = 1;
      while (i + run < total && l[i + run] === v) run++;
      i += run;
      if (v === 0) {
        while (run >= 11) {
          const n = Math.min(run, 138);
          add(18, n - 11);
          run -= n;
        }
        if (run >= 3) {
          add(17, run - 3);
          run = 0;
        }
      } else {
        add(v, 0);
        run--;
        while (run >= 3) {
          const n = Math.min(run, 6);
          add(16, n - 3);
          run -= n;
        }
      }
      for (; run > 0; run--) add(v, 0);
    }
  }
}

// ENCODER_BYTES is what one Deflater holds.
export const ENCODER_BYTES =
  2 * WINDOW + // window
  2 * (1 << HASH_BITS) + // head
  2 * WINDOW + // prev
  4 * MAX_TOKENS + // tokens
  (2 + 2 + 1 + 1 + 2 + 2) * MAX_LIT_CODES +
  (1 + 2) * (MAX_LIT_CODES + MAX_DIST_CODES);
