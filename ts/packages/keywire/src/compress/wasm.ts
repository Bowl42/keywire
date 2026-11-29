// The WebAssembly engine of keywire/compress: zlib-rs (zlib-wasm.ts, built
// by scripts/build-wasm.sh), raw deflate and inflate, an encoder or decoder
// per stream direction carrying its context from block to block. It is
// loaded once, as first needed; where WebAssembly is missing, or the page's
// Content-Security-Policy refuses to compile it, the JS engine (deflate.ts,
// inflate.ts) does the work instead. Its encoders write other bytes than
// the JS one, as valid for every decoder (spec/compression.md); its
// decoder refuses what the spec refuses.
import type { Bytes } from "../noise/crypto.ts";
import { ZLIB_WASM } from "./zlib-wasm.ts";

// What one encoder and one decoder hold in the module's memory (measured:
// about 294 and 76 KiB), as the connection's budget counts them.
export const WASM_ENCODER_BYTES = 300 * 1024;
export const WASM_DECODER_BYTES = 80 * 1024;

// The most encoders and decoders the module holds at once, live or kept for
// reuse: its memory, which never shrinks, stays below about 10 MiB (and
// within the 16 MiB it declares as its maximum). Past them, a stream uses
// the JS engine.
export const MAX_WASM_ENCODERS = 16;
export const MAX_WASM_DECODERS = 64;

// The levels: 2 for the blocks of a burst (the fast path), about the JS
// fast path's ratio; 4 otherwise, about the JS lazy matching's.
const FAST_LEVEL = 2;
const LEVEL = 4;

interface Exports {
  memory: WebAssembly.Memory;
  io_size(): number;
  in_buf(): number;
  out_buf(): number;
  enc_new(level: number): number;
  enc_free(h: number): void;
  enc_level(h: number, level: number): number;
  enc_reset(h: number, n: number): number;
  enc_context(h: number): number;
  enc_block(h: number, n: number): number;
  dec_new(): number;
  dec_reset(h: number): number;
  dec_free(h: number): void;
  dec_block(h: number, n: number, cap: number): number;
}

interface Module {
  x: Exports;
  in: number;
  out: number;
  io: number;
}

let module: Module | null | undefined;
let enabled = true;

// useWasm turns the engine off or on, for tests and measurements; it is on
// by default.
export function useWasm(on: boolean): void {
  enabled = on;
}

function base64(s: string): Uint8Array<ArrayBuffer> {
  const fromBase64 = (
    Uint8Array as unknown as { fromBase64?: (s: string) => Uint8Array<ArrayBuffer> }
  ).fromBase64;
  if (fromBase64) return fromBase64(s);
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// load compiles and instantiates the module, once; null where it cannot.
function load(): Module | null {
  if (module !== undefined) return module;
  try {
    if (typeof WebAssembly !== "object") throw new Error("no WebAssembly");
    const instance = new WebAssembly.Instance(new WebAssembly.Module(base64(ZLIB_WASM)), {});
    const x = instance.exports as unknown as Exports;
    module = { x, in: x.in_buf(), out: x.out_buf(), io: x.io_size() };
  } catch {
    module = null;
  }
  return module;
}

// wasmAvailable reports whether the engine is on and loads.
export function wasmAvailable(): boolean {
  return enabled && load() !== null;
}

const freeEncoders: number[] = [];
const freeDecoders: number[] = [];
let encoders = 0;
let decoders = 0;

// WasmEncoder is a stream direction's encoder. The context it carries is
// read back (context) when the stream gives it up, and set (reset) when
// a stream takes one.
export class WasmEncoder {
  readonly #m: Module;
  #h: number;
  #level = LEVEL;

  constructor(m: Module, h: number) {
    this.#m = m;
    this.#h = h;
  }

  // block returns the body of a deflate block of data, 1 to 65536 bytes,
  // sync-flushed, without the final 00 00 FF FF.
  block(data: Bytes, fast: boolean): Bytes {
    const { x } = this.#m;
    const level = fast ? FAST_LEVEL : LEVEL;
    if (level !== this.#level) {
      if (x.enc_level(this.#h, level) !== 0) throw new Error("keywire: wasm deflate level");
      this.#level = level;
    }
    new Uint8Array(x.memory.buffer).set(data, this.#m.in);
    const n = x.enc_block(this.#h, data.length);
    if (n < 5) throw new Error("keywire: wasm deflate failed");
    return new Uint8Array(x.memory.buffer).slice(this.#m.out, this.#m.out + n - 4);
  }

  // reset empties the context, or sets it to the last 32 KiB of dict.
  reset(dict?: Uint8Array): void {
    const { x } = this.#m;
    const d = dict ? dict.subarray(Math.max(0, dict.length - 32768)) : new Uint8Array(0);
    new Uint8Array(x.memory.buffer).set(d, this.#m.in);
    if (x.enc_reset(this.#h, d.length) !== 0) throw new Error("keywire: wasm deflate reset");
  }

  // context is the last 32 KiB of what the encoder deflated: the peer's
  // context.
  context(): Uint8Array {
    const { x } = this.#m;
    const n = x.enc_context(this.#h);
    if (n < 0) throw new Error("keywire: wasm deflate context");
    return new Uint8Array(x.memory.buffer).slice(this.#m.out, this.#m.out + n);
  }

  // release gives the encoder back, kept for reuse.
  release(): void {
    if (this.#h === 0) return;
    freeEncoders.push(this.#h);
    this.#h = 0;
  }
}

// wasmEncoder takes an encoder with an empty context; undefined where the
// engine is off or missing, or all MAX_WASM_ENCODERS are taken.
export function wasmEncoder(): WasmEncoder | undefined {
  const m = enabled ? load() : null;
  if (!m) return undefined;
  let h = freeEncoders.pop();
  if (h === undefined) {
    if (encoders >= MAX_WASM_ENCODERS) return undefined;
    h = m.x.enc_new(LEVEL);
    if (h === 0) return undefined;
    encoders++;
  } else if (m.x.enc_level(h, LEVEL) !== 0) {
    // Given back at whatever level its last block took: set to the one a
    // new encoder starts at, as its wrapper assumes.
    m.x.enc_free(h);
    encoders--;
    return undefined;
  }
  const e = new WasmEncoder(m, h);
  e.reset();
  return e;
}

// WasmDecoder is a stream direction's decoder.
export class WasmDecoder {
  readonly #m: Module;
  #h: number;

  constructor(m: Module, h: number) {
    this.#m = m;
    this.#h = h;
  }

  // block decodes a body and its 00 00 FF FF into a block of size bytes;
  // undefined where the body is malformed (spec/compression.md,
  // Decoding): a DEFLATE block that ends the stream, codes or distances
  // RFC 1951 refuses, input not all taken, or output of another size.
  block(input: Uint8Array, size: number): Bytes | undefined {
    const { x } = this.#m;
    if (this.#h === 0 || input.length > this.#m.io) return undefined;
    new Uint8Array(x.memory.buffer).set(input, this.#m.in);
    const n = x.dec_block(this.#h, input.length, size + 1);
    if (n !== size) return undefined;
    return new Uint8Array(x.memory.buffer).slice(this.#m.out, this.#m.out + n);
  }

  // release gives the decoder back, emptied, for reuse.
  release(): void {
    if (this.#h === 0) return;
    if (this.#m.x.dec_reset(this.#h) === 0) freeDecoders.push(this.#h);
    else {
      this.#m.x.dec_free(this.#h);
      decoders--;
    }
    this.#h = 0;
  }
}

// wasmDecoder takes a decoder with an empty context; undefined where the
// engine is off or missing, or all MAX_WASM_DECODERS are taken.
export function wasmDecoder(): WasmDecoder | undefined {
  const m = enabled ? load() : null;
  if (!m) return undefined;
  let h = freeDecoders.pop();
  if (h === undefined) {
    if (decoders >= MAX_WASM_DECODERS) return undefined;
    h = m.x.dec_new();
    if (h === 0) return undefined;
    decoders++;
  }
  return new WasmDecoder(m, h);
}

// wasmCounts reports the encoders and decoders the module holds, live or
// kept, for tests.
export function wasmCounts(): { encoders: number; decoders: number } {
  return { encoders, decoders };
}
