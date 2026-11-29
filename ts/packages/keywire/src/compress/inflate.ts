// The strict inflater of spec/compression.md (Go: internal/compress): it
// decodes one deflate block from the context and refuses everything the Go
// implementation refuses, stopping at the first byte past the block's size.

import { CompressionError, MAX_BLOCK } from "../mux/codec.ts";

export { CompressionError, MAX_BLOCK };

const corrupt = (why: string) => new CompressionError(why);

// SLACK is how much longer than its data a deflate body may be.
export const SLACK = 1024;
// WINDOW is the context: the most a back-reference reaches.
export const WINDOW = 32768;
// MAX_BODY is the longest deflate body.
export const MAX_BODY = MAX_BLOCK + SLACK;
// SYNC_MARKER ends every deflate body, and is not sent.
export const SYNC_MARKER = Uint8Array.of(0x00, 0x00, 0xff, 0xff);

const MAX_LIT_CODES = 286;
const MAX_DIST_CODES = 30;
const FIXED_LIT = 288;
const MAX_BITS = 15;
// FAST_BITS is the width of the lookup table; longer codes are decoded a
// bit at a time.
const FAST_BITS = 9;

class Huffman {
  readonly count = new Uint16Array(MAX_BITS + 1);
  readonly symbol = new Uint16Array(FIXED_LIT);
  // fast maps the next FAST_BITS input bits to symbol<<4 | length, or 0
  // where no code of at most FAST_BITS bits matches.
  readonly fast = new Uint16Array(1 << FAST_BITS);
  empty = false;

  // construct returns 0 for a complete code (or one with no codes), the
  // count of missing codes for an incomplete one, and a negative number for
  // an over-subscribed one.
  construct(lengths: Uint8Array): number {
    const count = this.count;
    count.fill(0);
    for (const l of lengths) count[l]!++;
    this.fast.fill(0);
    this.empty = count[0] === lengths.length;
    if (this.empty) return 0;
    let left = 1;
    for (let l = 1; l <= MAX_BITS; l++) {
      left <<= 1;
      left -= count[l]!;
      if (left < 0) return left;
    }
    const offs = new Uint16Array(MAX_BITS + 2);
    for (let l = 1; l <= MAX_BITS; l++) offs[l + 1] = offs[l]! + count[l]!;
    for (let sym = 0; sym < lengths.length; sym++) {
      const l = lengths[sym]!;
      if (l !== 0) this.symbol[offs[l]!++] = sym;
    }
    let code = 0;
    let idx = 0;
    for (let l = 1; l <= FAST_BITS; l++) {
      for (let k = 0; k < count[l]!; k++) {
        const rev = reverse(code, l);
        const entry = (this.symbol[idx]! << 4) | l;
        for (let r = rev; r < 1 << FAST_BITS; r += 1 << l) this.fast[r] = entry;
        code++;
        idx++;
      }
      code <<= 1;
    }
    return left;
  }
}

function reverse(code: number, n: number): number {
  let r = 0;
  for (let i = 0; i < n; i++) {
    r = (r << 1) | (code & 1);
    code >>= 1;
  }
  return r;
}

export const LEN_BASE = Uint16Array.of(
  3,
  4,
  5,
  6,
  7,
  8,
  9,
  10,
  11,
  13,
  15,
  17,
  19,
  23,
  27,
  31,
  35,
  43,
  51,
  59,
  67,
  83,
  99,
  115,
  131,
  163,
  195,
  227,
  258,
);
export const LEN_EXTRA = Uint8Array.of(
  0,
  0,
  0,
  0,
  0,
  0,
  0,
  0,
  1,
  1,
  1,
  1,
  2,
  2,
  2,
  2,
  3,
  3,
  3,
  3,
  4,
  4,
  4,
  4,
  5,
  5,
  5,
  5,
  0,
);
export const DIST_BASE = Uint16Array.of(
  1,
  2,
  3,
  4,
  5,
  7,
  9,
  13,
  17,
  25,
  33,
  49,
  65,
  97,
  129,
  193,
  257,
  385,
  513,
  769,
  1025,
  1537,
  2049,
  3073,
  4097,
  6145,
  8193,
  12289,
  16385,
  24577,
);
export const DIST_EXTRA = Uint8Array.of(
  0,
  0,
  0,
  0,
  1,
  1,
  2,
  2,
  3,
  3,
  4,
  4,
  5,
  5,
  6,
  6,
  7,
  7,
  8,
  8,
  9,
  9,
  10,
  10,
  11,
  11,
  12,
  12,
  13,
  13,
);
export const CL_ORDER = Uint8Array.of(
  16,
  17,
  18,
  0,
  8,
  7,
  9,
  6,
  10,
  5,
  11,
  4,
  12,
  3,
  13,
  2,
  14,
  1,
  15,
);

let fixedCodes: { lit: Huffman; dist: Huffman } | undefined;

function fixed(): { lit: Huffman; dist: Huffman } {
  if (fixedCodes) return fixedCodes;
  const l = new Uint8Array(FIXED_LIT);
  l.fill(8, 0, 144);
  l.fill(9, 144, 256);
  l.fill(7, 256, 280);
  l.fill(8, 280, 288);
  const lit = new Huffman();
  lit.construct(l);
  const dist = new Huffman();
  dist.construct(new Uint8Array(MAX_DIST_CODES).fill(5));
  fixedCodes = { lit, dist };
  return fixedCodes;
}

// Context is a direction's context: the last WINDOW bytes its deflate
// blocks carried, in a ring.
export class Context {
  readonly buf = new Uint8Array(WINDOW);
  // head is where the next byte goes; n the bytes held, at most WINDOW.
  head = 0;
  n = 0;

  // add appends a block's output.
  add(b: Uint8Array): void {
    if (b.length >= WINDOW) {
      this.buf.set(b.subarray(b.length - WINDOW));
      this.head = 0;
      this.n = WINDOW;
      return;
    }
    const k = Math.min(b.length, WINDOW - this.head);
    this.buf.set(b.subarray(0, k), this.head);
    this.buf.set(b.subarray(k), 0);
    this.head = (this.head + b.length) & (WINDOW - 1);
    this.n = Math.min(this.n + b.length, WINDOW);
  }
}

// Inflater decodes one block at a time. Decoding is synchronous, so one
// inflater, and its tables, serves every stream.
export class Inflater {
  #in: Uint8Array = new Uint8Array(0);
  #pos = 0;
  // The bit buffer holds at most 32 bits: it is refilled a byte at a time
  // up to what the next read needs.
  #bitbuf = 0;
  #bitcnt = 0;
  #out: Uint8Array = new Uint8Array(0);
  #ctx: Context | undefined;
  #end = 0;
  #limit = 0;
  readonly #lit = new Huffman();
  readonly #dist = new Huffman();
  readonly #lens = new Uint8Array(MAX_LIT_CODES + MAX_DIST_CODES);

  // inflate decodes input, a deflate body followed by the sync marker, into
  // out, size bytes, with ctx the context, which it leaves as it was. It
  // throws CompressionError unless every rule of spec/compression.md
  // holds.
  inflate(ctx: Context, out: Uint8Array, size: number, input: Uint8Array): void {
    this.#in = input;
    this.#pos = 0;
    this.#bitbuf = 0;
    this.#bitcnt = 0;
    this.#out = out;
    this.#ctx = ctx;
    this.#end = 0;
    this.#limit = size;
    try {
      for (;;) {
        if (this.#pos === input.length && this.#bitcnt === 0) throw corrupt("no end");
        const hdr = this.#bits(3);
        if (hdr < 0 || (hdr & 1) !== 0) throw corrupt("bfinal");
        switch (hdr >> 1) {
          case 0:
            if (this.#stored()) {
              if (this.#end !== this.#limit) throw corrupt("size");
              return;
            }
            break;
          case 1: {
            const f = fixed();
            this.#codes(f.lit, f.dist);
            break;
          }
          case 2:
            this.#dynamic();
            break;
          default:
            throw corrupt("block type");
        }
      }
    } finally {
      this.#in = new Uint8Array(0);
      this.#out = this.#in;
      this.#ctx = undefined;
    }
  }

  // #bits reads n bits (at most 16), or returns -1 past the input.
  #bits(n: number): number {
    while (this.#bitcnt < n) {
      if (this.#pos === this.#in.length) return -1;
      this.#bitbuf |= this.#in[this.#pos++]! << this.#bitcnt;
      this.#bitcnt += 8;
    }
    const v = this.#bitbuf & ((1 << n) - 1);
    this.#bitbuf >>>= n;
    this.#bitcnt -= n;
    return v;
  }

  // #stored copies a stored block and reports whether it was the empty one
  // that ends the input.
  #stored(): boolean {
    // The bits aligning to a byte are ignored, as RFC 1951 has them; whole
    // bytes already taken into the bit buffer are given back.
    this.#pos -= this.#bitcnt >> 3;
    this.#bitbuf = 0;
    this.#bitcnt = 0;
    const input = this.#in;
    const p = this.#pos;
    if (input.length - p < 4) throw corrupt("stored short");
    const n = input[p]! | (input[p + 1]! << 8);
    if (input[p + 2] !== (~input[p]! & 0xff) || input[p + 3] !== (~input[p + 1]! & 0xff))
      throw corrupt("nlen");
    this.#pos += 4;
    if (input.length - this.#pos < n || this.#limit - this.#end < n)
      throw corrupt("stored overrun");
    this.#out.set(input.subarray(this.#pos, this.#pos + n), this.#end);
    this.#end += n;
    this.#pos += n;
    return n === 0 && this.#pos === input.length;
  }

  // #decode reads one symbol of h, or returns -1.
  #decode(h: Huffman): number {
    if (h.empty) return -1;
    // Fast path: enough bits buffered, or bufferable, for the table.
    while (this.#bitcnt < FAST_BITS && this.#pos < this.#in.length) {
      this.#bitbuf |= this.#in[this.#pos++]! << this.#bitcnt;
      this.#bitcnt += 8;
    }
    if (this.#bitcnt >= FAST_BITS) {
      const e = h.fast[this.#bitbuf & ((1 << FAST_BITS) - 1)]!;
      if (e !== 0) {
        const l = e & 15;
        this.#bitbuf >>>= l;
        this.#bitcnt -= l;
        return e >> 4;
      }
    }
    // Slow path: canonical decoding, a bit at a time (puff).
    let code = 0;
    let first = 0;
    let index = 0;
    for (let l = 1; l <= MAX_BITS; l++) {
      const b = this.#bits(1);
      if (b < 0) return -1;
      code |= b;
      const count = h.count[l]!;
      if (code - count < first) return h.symbol[index + (code - first)]!;
      index += count;
      first += count;
      first <<= 1;
      code <<= 1;
    }
    return -1;
  }

  #codes(lit: Huffman, dist: Huffman): void {
    const out = this.#out;
    for (;;) {
      let sym = this.#decode(lit);
      if (sym < 0) throw corrupt("symbol");
      if (sym < 256) {
        if (this.#end === this.#limit) throw corrupt("literal past size");
        out[this.#end++] = sym;
        continue;
      }
      if (sym === 256) return;
      sym -= 257;
      if (sym >= 29) throw corrupt("length symbol");
      let e = this.#bits(LEN_EXTRA[sym]!);
      if (e < 0) throw corrupt("extra bits");
      const n = LEN_BASE[sym]! + e;
      const ds = this.#decode(dist);
      if (ds < 0 || ds >= MAX_DIST_CODES) throw corrupt("distance symbol");
      e = this.#bits(DIST_EXTRA[ds]!);
      if (e < 0) throw corrupt("extra bits");
      const d = DIST_BASE[ds]! + e;
      // A distance reaches into the block's output, then the context,
      // never past it.
      const ctx = this.#ctx!;
      if (d > this.#end + ctx.n || this.#limit - this.#end < n) throw corrupt("distance");
      const from = this.#end - d;
      if (from >= 0) {
        if (d >= n) out.copyWithin(this.#end, from, from + n);
        else for (let i = 0; i < n; i++) out[this.#end + i] = out[from + i]!;
      } else {
        // From the context, in at most two runs of the ring, then from the
        // output if the match runs on into it.
        const k = Math.min(n, -from);
        const start = (ctx.head + from) & (WINDOW - 1);
        const first = Math.min(k, WINDOW - start);
        out.set(ctx.buf.subarray(start, start + first), this.#end);
        out.set(ctx.buf.subarray(0, k - first), this.#end + first);
        for (let i = k; i < n; i++) out[this.#end + i] = out[from + i]!;
      }
      this.#end += n;
    }
  }

  #dynamic(): void {
    const v = this.#bits(14);
    if (v < 0) throw corrupt("header");
    const nlen = (v & 31) + 257;
    const ndist = ((v >> 5) & 31) + 1;
    const ncode = (v >> 10) + 4;
    if (nlen > MAX_LIT_CODES || ndist > MAX_DIST_CODES) throw corrupt("hlit hdist");
    const cl = new Uint8Array(19);
    for (let i = 0; i < ncode; i++) {
      const b = this.#bits(3);
      if (b < 0) throw corrupt("code lengths");
      cl[CL_ORDER[i]!] = b;
    }
    // The code-length code must be complete.
    if (this.#lit.construct(cl) !== 0) throw corrupt("code-length code");
    const lens = this.#lens.subarray(0, nlen + ndist);
    for (let i = 0; i < lens.length; ) {
      const sym = this.#decode(this.#lit);
      if (sym < 0) throw corrupt("code-length symbol");
      if (sym < 16) {
        lens[i++] = sym;
        continue;
      }
      let l = 0;
      let rep: number;
      if (sym === 16) {
        if (i === 0) throw corrupt("repeat first");
        l = lens[i - 1]!;
        rep = this.#bits(2);
        if (rep >= 0) rep += 3;
      } else if (sym === 17) {
        rep = this.#bits(3);
        if (rep >= 0) rep += 3;
      } else {
        rep = this.#bits(7);
        if (rep >= 0) rep += 11;
      }
      if (rep < 0 || i + rep > lens.length) throw corrupt("repeat overrun");
      lens.fill(l, i, i + rep);
      i += rep;
    }
    if (lens[256] === 0) throw corrupt("no end of block");
    // Incomplete codes only as a single code of length 1 (or, for
    // distances, no codes at all).
    let r = this.#lit.construct(lens.subarray(0, nlen));
    if (r !== 0 && (r < 0 || nlen !== this.#lit.count[0]! + this.#lit.count[1]!))
      throw corrupt("literal/length code");
    r = this.#dist.construct(lens.subarray(nlen));
    if (r !== 0 && (r < 0 || ndist !== this.#dist.count[0]! + this.#dist.count[1]!))
      throw corrupt("distance code");
    this.#codes(this.#lit, this.#dist);
  }
}
