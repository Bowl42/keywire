// Blocks of a deflate stream (spec/compression.md; Go: internal/compress):
// a direction is a sequence of blocks of at most 64 KiB, each deflated with
// a sync flush in the direction's context, or plain, outside it.
import {
  type CodecBudget,
  type CodecReader,
  type CodecWriter,
  CompressionMemoryError,
} from "../mux/codec.ts";
import type { Bytes } from "../noise/crypto.ts";
import { Deflater, ENCODER_BYTES } from "./deflate.ts";
import {
  CompressionError,
  Context,
  Inflater,
  MAX_BLOCK,
  MAX_BODY,
  SLACK,
  SYNC_MARKER,
  WINDOW,
} from "./inflate.ts";
import {
  WASM_DECODER_BYTES,
  WASM_ENCODER_BYTES,
  type WasmDecoder,
  WasmEncoder,
  wasmAvailable,
  wasmDecoder,
  wasmEncoder,
} from "./wasm.ts";

export { CompressionError, ENCODER_BYTES, MAX_BLOCK, MAX_BODY, SLACK, WINDOW };

// WINDOW_BYTES is what a writer whose encoder went to another keeps: its
// context.
export const WINDOW_BYTES = WINDOW;
// MAX_UVARINT bounds the head (MAX_BLOCK*2+1) and length uvarints.
const MAX_UVARINT = 3;

// maxEncoded is the longest block carrying size bytes.
export const maxEncoded = (size: number): number => 2 * MAX_UVARINT + size + SLACK;

function putUvarint(out: Bytes, off: number, v: number): number {
  while (v >= 0x80) {
    out[off++] = (v & 0x7f) | 0x80;
    v = Math.floor(v / 128);
  }
  out[off++] = v;
  return off;
}

function uvarintLen(v: number): number {
  let n = 1;
  while (v >= 0x80) {
    v = Math.floor(v / 128);
    n++;
  }
  return n;
}

// appendPlain returns a plain block of data, 1 to MAX_BLOCK bytes.
// plainHead is the head of a plain block of size bytes.
export function plainHead(size: number): Bytes {
  const head = size * 2 + 1;
  const out = new Uint8Array(uvarintLen(head));
  putUvarint(out, 0, head);
  return out;
}

export function plainBlock(data: Bytes): Bytes {
  const head = plainHead(data.length);
  const out = new Uint8Array(head.length + data.length);
  out.set(head);
  out.set(data, head.length);
  return out;
}

// Encoder compresses one direction of a stream: its context runs from one
// block to the next.
export class Encoder {
  readonly #d: Deflater;

  constructor(d: Deflater = new Deflater()) {
    this.#d = d;
  }

  // reset sets the context to the last WINDOW bytes of dict, as after an
  // encoder passed to another stream and back.
  reset(dict?: Uint8Array): void {
    this.#d.reset(dict);
  }

  // block returns a deflate block of data, 1 to MAX_BLOCK bytes; fast,
  // made with the fast path.
  block(data: Bytes, fast = false): Bytes {
    return frame(this.#d, data, fast);
  }
}

// frame encodes data with d, framed as a deflate block.
function frame(
  d: { block(data: Bytes, fast: boolean): Uint8Array },
  data: Bytes,
  fast: boolean,
): Bytes {
  const body = d.block(data, fast);
  if (body.length < 1 || body.length > data.length + SLACK)
    throw new Error("keywire: deflate output out of bounds");
  const head = data.length * 2;
  const out = new Uint8Array(uvarintLen(head) + uvarintLen(body.length) + body.length);
  out.set(body, putUvarint(out, putUvarint(out, 0, head), body.length));
  return out;
}

// encodeBlocks encodes msgs as the deflate blocks of one stream direction,
// one each, the encoder first reset with the last WINDOW bytes of what it
// encoded before each message whose index is in resets, and each whose
// index is in fast made with the fast path: the blocks Go's encoder
// writes for the same (keywire-peer -deflate-oracle).
export function encodeBlocks(msgs: Bytes[], resets: number[] = [], fast: number[] = []): Bytes[] {
  const d = new Deflater();
  d.reset();
  const at = new Set(resets);
  const quick = new Set(fast);
  const blocks: Bytes[] = [];
  let sent: Uint8Array = new Uint8Array(0);
  for (let i = 0; i < msgs.length; i++) {
    if (at.has(i)) d.reset(sent);
    blocks.push(frame(d, msgs[i]!, quick.has(i)));
    const next = new Uint8Array(Math.min(WINDOW, sent.length + msgs[i]!.length));
    const tail = msgs[i]!.subarray(Math.max(0, msgs[i]!.length - next.length));
    next.set(sent.subarray(sent.length - (next.length - tail.length)));
    next.set(tail, next.length - tail.length);
    sent = next;
  }
  return blocks;
}

// Spare encoders, given back by streams that ended or lent theirs; at most
// a few are kept.
const spare: Deflater[] = [];
const SPARE = 4;

// Budget bounds the memory the writers given it hold, all together: an
// encoder (ENCODER_BYTES) for each writing with one, the context
// (WINDOW_BYTES) for each that had its encoder taken, and the stage
// (MAX_BLOCK) of each stream gathering writes. A writer short of
// room takes it from those used longest ago: first their encoders,
// keeping their contexts, then their contexts, which they then start
// again without. Neither changes what the peer decodes; a writer that
// finds no room at all writes plain blocks.
export class Budget implements CodecBudget {
  readonly limit: number;
  used = 0;
  #tick = 0;
  readonly holders = new Set<BlockWriter>();
  readonly #idleMs: number;
  #sweep: ReturnType<typeof setTimeout> | undefined;

  // A writer that has not written for idleMs gives its encoder up and
  // keeps its context; never if idleMs is 0.
  constructor(limit: number, idleMs = 0) {
    this.limit = limit;
    this.#idleMs = idleMs;
  }

  // grow gives w need more bytes, taking them from others if it must.
  grow(w: BlockWriter, need: number): boolean {
    w.lastUse = ++this.#tick;
    w.at = Date.now();
    if (this.used + need > this.limit && !this.#take(w, this.used + need - this.limit))
      return false;
    this.used += need;
    w.held += need;
    this.holders.add(w);
    this.#arm();
    return true;
  }

  // reserve takes n bytes for a stage if they are free with room for an
  // encoder besides: a stage is worth less than an encoder or a context,
  // and never takes one's place.
  reserve(n: number): boolean {
    if (this.used + n + ENCODER_BYTES > this.limit) return false;
    this.used += n;
    return true;
  }

  release(n: number): void {
    this.used -= n;
  }

  // reserveDecode takes n bytes for a decoding direction, from writers if
  // it must, as grow does for an encoder: a block that arrived must be
  // decoded, while an encoder or a context given up costs only ratio.
  reserveDecode(n: number): boolean {
    if (this.used + n > this.limit && !this.#take(undefined, this.used + n - this.limit))
      return false;
    this.used += n;
    return true;
  }

  touch(w: BlockWriter): void {
    w.lastUse = ++this.#tick;
    w.at = Date.now();
  }

  // #arm has idle encoders swept once idleMs has passed. The timer keeps
  // no Node process alive.
  #arm(): void {
    if (this.#idleMs <= 0 || this.#sweep !== undefined) return;
    this.#sweep = setTimeout(() => this.#sweepIdle(), this.#idleMs);
    (this.#sweep as { unref?: () => void }).unref?.();
  }

  // #sweepIdle takes the encoders of writers idle for idleMs, and looks
  // again later while any encoder is held. Encoding is synchronous, so no
  // writer is in the middle of a block here.
  #sweepIdle(): void {
    this.#sweep = undefined;
    const now = Date.now();
    let held = false;
    for (const w of this.holders) {
      if (!w.hasEncoder) continue;
      if (now - w.at >= this.#idleMs) w.shrink(true);
      else held = true;
    }
    if (held) this.#arm();
  }

  // #take frees at least n bytes from writers other than w, least
  // recently used first: encoders, then contexts.
  #take(w: BlockWriter | undefined, n: number): boolean {
    const others = [...this.holders].filter((v) => v !== w).sort((x, y) => x.lastUse - y.lastUse);
    let freed = 0;
    for (const encoders of [true, false]) {
      for (const v of others) {
        if (freed >= n) return true;
        freed += v.shrink(encoders);
      }
    }
    return freed >= n;
  }
}

// BlockWriter encodes one direction of a stream, a block at a time: plan
// takes an encoder from the budget if it needs one and says the most the
// block can take, before block encodes anything. Without room, or with
// compression off, blocks go plain, outside the context.
// Data that does not compress is not worth an encoder's time, as in Go: a
// writer samples what its deflate blocks make of SKIP_SAMPLE bytes, and
// where they come to SKIP_RATIO of the data or more, sends the next
// SKIP_FIRST bytes plain, then probes again; each failed probe doubles the
// plain run, up to SKIP_MOST.
// A deflate block of FAST_FROM bytes or more whose credit was there at
// once is made with the encoder's fast path, as in Go: so large a block is
// a burst's, and credit at once means the link keeps up with the encoder.
const FAST_FROM = 32 << 10;
const SKIP_SAMPLE = 16 << 10;
const SKIP_RATIO = 0.95;
const SKIP_FIRST = 64 << 10;
const SKIP_MOST = 1 << 20;

export class BlockWriter implements CodecWriter {
  // compress is the mode encode uses.
  compress = true;
  readonly #budget: Budget | undefined;
  #enc: Deflater | WasmEncoder | undefined;
  // #encBytes is what the budget counts for the encoder, by its engine.
  #encBytes = 0;
  // #ctx is the context while the writer has no encoder: undefined also
  // when it never had one, or gave it up.
  #ctx: Uint8Array | undefined;
  #closed = false;
  #deflate = false;
  // held is what the budget counts for the writer; lastUse when it last
  // wrote.
  held = 0;
  lastUse = 0;
  // at is when it last wrote, in ms.
  at = 0;
  // Deflated data since the last decision and what it came to; data still
  // to go plain, and the last plain run.
  #sampled = 0;
  #made = 0;
  #plain = 0;
  #run = 0;
  // noSkip, set only by measurements, deflates whatever the data.
  noSkip = false;

  constructor(budget?: Budget) {
    this.#budget = budget;
  }

  plan(size: number, compress: boolean): number {
    if (size < 1 || size > MAX_BLOCK) throw new RangeError("keywire: block size out of range");
    this.#deflate =
      compress && !this.#closed && (this.#plain <= 0 || this.noSkip) && this.#encoder();
    return this.#deflate ? maxEncoded(size) : MAX_UVARINT + size;
  }

  // block encodes chunk as plan last decided: a deflate block, whole, or a
  // plain block's head and the chunk itself, uncopied.
  block(chunk: Bytes, creditAtOnce = false): Bytes[] {
    if (this.#deflate && this.#enc) {
      const b = frame(this.#enc, chunk, creditAtOnce && chunk.length >= FAST_FROM);
      this.#sample(chunk.length, b.length);
      return [b];
    }
    // Only plain data sent counts against the plain run: block is called
    // once the block is committed, plan perhaps more often.
    if (this.#plain > 0) this.#plain -= chunk.length;
    return [plainHead(chunk.length), chunk];
  }

  // encode encodes data whole, for tests and measurements.
  encode(data: Bytes): Bytes {
    const parts: Bytes[] = [];
    for (let off = 0; off < data.length; off += MAX_BLOCK) {
      const chunk = data.subarray(off, Math.min(data.length, off + MAX_BLOCK));
      this.plan(chunk.length, this.compress);
      parts.push(...this.block(chunk));
    }
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let off = 0;
    for (const p of parts) {
      out.set(p, off);
      off += p.length;
    }
    return out;
  }

  // #sample counts a deflate block of n bytes of data that came to made,
  // and decides once it has seen SKIP_SAMPLE bytes.
  #sample(n: number, made: number): void {
    this.#sampled += n;
    this.#made += made;
    if (this.#sampled < SKIP_SAMPLE) return;
    if (this.#made >= SKIP_RATIO * this.#sampled) {
      this.#run = Math.min(Math.max(2 * this.#run, SKIP_FIRST), SKIP_MOST);
      this.#plain = this.#run;
    } else this.#run = 0;
    this.#sampled = 0;
    this.#made = 0;
  }

  // #encoder makes sure the writer has an encoder, set to its context; it
  // returns false where the budget has no room for one.
  // The WebAssembly engine's, where it loads, has a free encoder, and the
  // budget room for one; else the JS engine's, smaller.
  #encoder(): boolean {
    if (this.#enc) {
      this.#budget?.touch(this);
      return true;
    }
    const kept = this.#ctx ? WINDOW_BYTES : 0;
    if (wasmAvailable() && this.#grow(WASM_ENCODER_BYTES - kept)) {
      const w = wasmEncoder();
      if (w) {
        w.reset(this.#ctx);
        this.#take(w, WASM_ENCODER_BYTES);
        return true;
      }
      this.#ungrow(WASM_ENCODER_BYTES - kept);
    }
    if (!this.#grow(ENCODER_BYTES - kept)) return false;
    const d = spare.pop() ?? new Deflater();
    d.reset(this.#ctx);
    this.#take(d, ENCODER_BYTES);
    return true;
  }

  #grow(n: number): boolean {
    return !this.#budget || this.#budget.grow(this, n);
  }

  #ungrow(n: number): void {
    const b = this.#budget;
    if (!b) return;
    b.used -= n;
    this.held -= n;
    if (this.held === 0) b.holders.delete(this);
  }

  #take(enc: Deflater | WasmEncoder, bytes: number): void {
    this.#enc = enc;
    this.#encBytes = bytes;
    this.#ctx = undefined;
  }

  get hasEncoder(): boolean {
    return this.#enc !== undefined;
  }

  // shrink gives up the encoder, keeping the context, or with encoders
  // false the context; it returns the bytes freed.
  shrink(encoders: boolean): number {
    const b = this.#budget!;
    if (encoders && this.#enc) {
      // The context it keeps is its encoder's window; an encoder that
      // never wrote leaves none, and then no charge.
      const ctx = this.#enc.context();
      this.#ctx = ctx.length > 0 ? ctx : undefined;
      giveBack(this.#enc);
      this.#enc = undefined;
      const freed = this.#encBytes - (this.#ctx ? WINDOW_BYTES : 0);
      b.used -= freed;
      this.held -= freed;
      if (this.held === 0) b.holders.delete(this);
      return freed;
    }
    if (!encoders && !this.#enc && this.#ctx) {
      this.#ctx = undefined;
      b.used -= WINDOW_BYTES;
      this.held -= WINDOW_BYTES;
      b.holders.delete(this);
      return WINDOW_BYTES;
    }
    return 0;
  }

  close(): void {
    if (this.#closed) return;
    this.#closed = true;
    this.#ctx = undefined;
    if (this.#enc) {
      giveBack(this.#enc);
      this.#enc = undefined;
    }
    const b = this.#budget;
    if (b) {
      b.used -= this.held;
      this.held = 0;
      b.holders.delete(this);
    }
  }
}

function giveBack(d: Deflater | WasmEncoder): void {
  if (d instanceof WasmEncoder) d.release();
  else if (spare.length < SPARE) spare.push(d);
}

enum Phase {
  Head,
  Length,
  Body,
  Plain,
}

// One inflater, and its tables, decodes every stream: decoding is
// synchronous.
const inflater = new Inflater();

// Source gives the stream's raw data, a chunk at a time, null at its end.
export type Source = () => Promise<Bytes | null>;

// BlockReader decodes one direction of a stream. It takes raw data from its
// source only as it needs it; a CompressionError is final.
export class BlockReader implements CodecReader {
  readonly #src: Source;
  #chunk: Bytes | undefined;
  #off = 0;
  #phase = Phase.Head;
  #size = 0;
  #left = 0;
  #body: Bytes | undefined;
  #bodyN = 0;
  // #ctx is the context, made at the first deflate block.
  #ctx: Context | undefined;
  #err: Error | undefined;
  // #budget, if set, counts what the reader holds: the context from the
  // first deflate block on (#ctxHeld), a block's body while it is read
  // (#bodyHeld bytes). The output is the caller's once returned.
  readonly #budget: Budget | undefined;
  #ctxHeld = false;
  #bodyHeld = 0;
  // #ended is set once endIfIdle gave the state up: reads end.
  #ended = false;
  // #reads counts the reads under way.
  #reads = 0;
  // #wasm is the WebAssembly engine's decoder, where the reader took one
  // at its first deflate block; it then holds the context. #ctxBytes is
  // what the budget counts for the context, by the engine.
  #wasm: WasmDecoder | undefined;
  #engine: "wasm" | "js" | undefined;
  #ctxBytes = WINDOW;

  constructor(src: Source, budget?: Budget) {
    this.#src = src;
    this.#budget = budget;
  }

  #fail(why: string): never {
    this.#release();
    const err = new CompressionError(why);
    this.#err = err;
    throw err;
  }

  #release(): void {
    this.#chunk = undefined;
    this.#dropBody();
    this.#ctx = undefined;
    this.#wasm?.release();
    this.#wasm = undefined;
    if (this.#ctxHeld) {
      this.#ctxHeld = false;
      this.#budget?.release(this.#ctxBytes);
    }
  }

  #dropBody(): void {
    this.#body = undefined;
    if (this.#bodyHeld) {
      this.#budget?.release(this.#bodyHeld);
      this.#bodyHeld = 0;
    }
  }

  // #hold has the budget count a block's body of n bytes, the context too
  // at the first deflate block; without room, the stream is refused.
  #hold(n: number): void {
    // The engine, at the first deflate block: the WebAssembly one's
    // decoder where there is one free and room for it and this block's
    // body together, else the JS one, which holds less.
    if (this.#engine === undefined) {
      const w = wasmDecoder();
      if (w && (!this.#budget || this.#budget.reserveDecode(WASM_DECODER_BYTES + n))) {
        this.#engine = "wasm";
        this.#wasm = w;
        this.#ctxBytes = WASM_DECODER_BYTES;
        if (this.#budget) {
          this.#ctxHeld = true;
          this.#bodyHeld = n;
        }
        return;
      }
      w?.release();
      this.#engine = "js";
    }
    if (!this.#budget) return;
    const need = n + (this.#ctxHeld ? 0 : this.#ctxBytes);
    if (!this.#budget.reserveDecode(need)) {
      this.#release();
      const err = new CompressionMemoryError();
      this.#err = err;
      throw err;
    }
    this.#ctxHeld = true;
    this.#bodyHeld = n;
  }

  // close gives up reading and frees the reader's buffers.
  close(): void {
    this.#err ??= new Error("keywire: reader closed");
    this.#release();
  }

  // endIfIdle frees the reader's state if it is between blocks with no
  // raw data at hand: the caller knows no more can come, and reads end.
  // A read under way may be about to take a block the caller no longer
  // sees queued: it is left to end, or take the block, itself.
  endIfIdle(): void {
    if (this.#reads > 0 || this.#phase !== Phase.Head || this.#have() || this.#ended) return;
    this.#ended = true;
    this.#release();
  }

  // #have says raw data is at hand, without waiting.
  #have(): boolean {
    return this.#chunk !== undefined && this.#off < this.#chunk.length;
  }

  // #more makes raw data available; false at the end of the stream.
  async #more(): Promise<boolean> {
    while (!this.#chunk || this.#off === this.#chunk.length) {
      const c = await this.#src();
      // Closed while waiting: nothing more is taken, or counted.
      if (this.#err) throw this.#err;
      if (c === null) return false;
      this.#chunk = c;
      this.#off = 0;
    }
    return true;
  }

  // read resolves with the next data, or null at the end of the stream.
  // An idle reader holds its context only.
  async read(): Promise<Bytes | null> {
    this.#reads++;
    try {
      return await this.#read();
    } finally {
      this.#reads--;
      if (this.#chunk && this.#off === this.#chunk.length) this.#chunk = undefined;
      // Closed, or failed, under the read: nothing it took stays counted.
      if (this.#err) this.#release();
    }
  }

  // #live throws where the reader was closed while a read waited: after
  // every await, before the read touches its state or reserves.
  #live(): void {
    if (this.#err) throw this.#err;
  }

  async #read(): Promise<Bytes | null> {
    for (;;) {
      if (this.#err) throw this.#err;
      if (this.#ended) return null;
      switch (this.#phase) {
        case Phase.Head: {
          const v = await this.#uvarint(true);
          this.#live();
          if (v === null) {
            this.#release();
            return null;
          }
          if (v < 2 || v > MAX_BLOCK * 2 + 1) this.#fail("head");
          this.#size = Math.floor(v / 2);
          if (v % 2 === 1) {
            this.#phase = Phase.Plain;
            this.#left = this.#size;
          } else this.#phase = Phase.Length;
          break;
        }
        case Phase.Length: {
          const v = (await this.#uvarint(false))!;
          this.#live();
          if (v < 1 || v > this.#size + SLACK) this.#fail("length");
          this.#hold(v + SYNC_MARKER.length);
          this.#left = v;
          this.#bodyN = 0;
          this.#body = new Uint8Array(v + SYNC_MARKER.length);
          this.#phase = Phase.Body;
          break;
        }
        case Phase.Body: {
          if (!(this.#have() || (await this.#more()))) this.#fail("truncated body");
          this.#live();
          const c = this.#chunk!;
          const n = Math.min(c.length - this.#off, this.#left - this.#bodyN);
          this.#body!.set(c.subarray(this.#off, this.#off + n), this.#bodyN);
          this.#off += n;
          this.#bodyN += n;
          if (this.#bodyN === this.#left) return this.#decode();
          break;
        }
        case Phase.Plain: {
          if (!(this.#have() || (await this.#more()))) this.#fail("plain truncated");
          this.#live();
          const c = this.#chunk!;
          const n = Math.min(c.length - this.#off, this.#left);
          const out = c.subarray(this.#off, this.#off + n);
          this.#off += n;
          this.#left -= n;
          if (this.#left === 0) this.#phase = Phase.Head;
          return out;
        }
      }
    }
  }

  #decode(): Bytes {
    const body = this.#body!;
    body.set(SYNC_MARKER, this.#left);
    this.#dropBody();
    if (this.#wasm) {
      const out = this.#wasm.block(body, this.#size);
      if (!out) this.#fail("deflate");
      this.#phase = Phase.Head;
      return out;
    }
    this.#ctx ??= new Context();
    // The output is the caller's: a fresh array, the block's size.
    const out = new Uint8Array(this.#size);
    try {
      inflater.inflate(this.#ctx, out, this.#size, body);
    } catch (e) {
      if (e instanceof CompressionError) this.#fail(e.why);
      throw e;
    }
    this.#ctx.add(out);
    this.#phase = Phase.Head;
    return out;
  }

  // #uvarint reads a shortest-form uvarint of at most MAX_UVARINT bytes;
  // at a block boundary (first), the end of the stream is null.
  async #uvarint(first: boolean): Promise<number | null> {
    let v = 0;
    for (let i = 0; ; i++) {
      if (!(this.#have() || (await this.#more()))) {
        if (first && i === 0) return null;
        this.#fail("truncated uvarint");
      }
      const b = this.#chunk![this.#off++]!;
      if (i === MAX_UVARINT) this.#fail("uvarint long");
      v += (b & 0x7f) * 2 ** (7 * i);
      if (b < 0x80) {
        if (i > 0 && b === 0) this.#fail("uvarint form");
        return v;
      }
    }
  }
}
