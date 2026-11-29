// The WebAssembly engine of keywire/compress: it loads in every runtime
// tested, refuses and decodes the shared block vectors as Go does, writes
// blocks both engines decode, counts what it holds in the budget, hands a
// context from one engine to the other, keeps its pools bounded, and gives
// way to the JS engine where it is off.
import { hexToBytes } from "@noble/hashes/utils.js";
import { afterEach, expect, test } from "vitest";
import vectors from "../../../../../testdata/vectors/compress/blocks.json";
import type { Bytes } from "../noise/crypto.ts";
import { BlockReader, BlockWriter, Budget, ENCODER_BYTES, WINDOW_BYTES } from "./block.ts";
import { CompressionError } from "./inflate.ts";
import { conversation, joined } from "./test-synthetic.ts";
import {
  MAX_WASM_DECODERS,
  MAX_WASM_ENCODERS,
  useWasm,
  WASM_DECODER_BYTES,
  WASM_ENCODER_BYTES,
  wasmAvailable,
  wasmCounts,
  wasmDecoder,
  wasmEncoder,
} from "./wasm.ts";

afterEach(() => useWasm(true));

// source feeds wire to a reader, chunk by chunk.
function source(wire: Uint8Array, chunk = 997): () => Promise<Bytes | null> {
  let off = 0;
  return async () => {
    if (off >= wire.length) return null;
    const c = wire.slice(off, Math.min(wire.length, off + chunk));
    off += c.length;
    return c;
  };
}

async function decodeAll(r: BlockReader): Promise<{ data: Uint8Array; err?: unknown }> {
  const parts: Uint8Array[] = [];
  let err: unknown;
  try {
    for (let c = await r.read(); c; c = await r.read()) parts.push(c.slice());
  } catch (e) {
    err = e;
  }
  const data = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    data.set(p, off);
    off += p.length;
  }
  return err === undefined ? { data } : { data, err };
}

function concat(parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

test("the WebAssembly engine loads", () => {
  expect(wasmAvailable()).toBe(true);
});

interface Vector {
  name: string;
  wire: string;
  data?: string;
  refused?: boolean;
}

test("decodes and refuses the shared block vectors as Go does", async () => {
  for (const v of (vectors as { vectors: Vector[] }).vectors) {
    const { data, err } = await decodeAll(new BlockReader(source(hexToBytes(v.wire))));
    expect(err !== undefined, v.name).toBe(v.refused === true);
    if (err !== undefined) expect(err, v.name).toBeInstanceOf(CompressionError);
    if (v.data !== undefined) expect(data, v.name).toEqual(hexToBytes(v.data));
  }
});

test("its blocks, small and of a burst, decode with both engines", async () => {
  const msgs = conversation(1 << 20);
  const w = new BlockWriter();
  const wire: Uint8Array[] = [];
  const sent: Uint8Array[] = [];
  // Small blocks, then the blocks of a burst (64 KiB, credit at once).
  for (const m of msgs.slice(0, 500)) {
    w.plan(m.length, true);
    wire.push(...w.block(m, true));
    sent.push(m);
  }
  for (const b of joined(msgs, 65536).slice(0, 8)) {
    const block = b.subarray(0, 65536);
    w.plan(block.length, true);
    wire.push(...w.block(block, true));
    sent.push(block);
  }
  w.close();
  const all = concat(wire);
  const want = concat(sent);
  for (const wasm of [true, false]) {
    useWasm(wasm);
    const { data, err } = await decodeAll(new BlockReader(source(all)));
    expect(err).toBeUndefined();
    expect(data).toEqual(want);
  }
  expect(all.length).toBeLessThan(want.length / 3);
});

test("a block cannot make more than its size, however small its body", async () => {
  // 1000 bytes of zeros, deflated, framed as a block of 10.
  const w = new BlockWriter();
  w.plan(1000, true);
  const [made] = w.block(new Uint8Array(1000), true);
  w.close();
  const body = made!.subarray(3);
  const bomb = concat([Uint8Array.of(20, body.length), body]);
  const { data, err } = await decodeAll(new BlockReader(source(bomb)));
  expect(err).toBeInstanceOf(CompressionError);
  expect(data.length).toBe(0);
});

test("the budget counts each engine's encoder and decoder", async () => {
  const budget = new Budget(4 << 20);
  const w = new BlockWriter(budget);
  const msg = joined(conversation(1 << 16), 4096)[0]!.subarray(0, 4096);
  w.plan(msg.length, true);
  const wire = concat(w.block(msg, true));
  expect(budget.used).toBe(WASM_ENCODER_BYTES);
  // Room for a JS encoder only: the JS engine's.
  const tight = new Budget(ENCODER_BYTES);
  const j = new BlockWriter(tight);
  j.plan(msg.length, true);
  j.block(msg, true);
  expect(tight.used).toBe(ENCODER_BYTES);
  // A decoding direction: the WebAssembly decoder, while it may decode
  // more.
  const rb = new Budget(4 << 20);
  let fed = false;
  const r = new BlockReader(async () => {
    if (fed) return new Promise<null>(() => {});
    fed = true;
    return wire;
  }, rb);
  expect(await r.read()).toEqual(msg);
  expect(rb.used).toBe(WASM_DECODER_BYTES);
  r.close();
  expect(rb.used).toBe(0);
  w.close();
  j.close();
  expect(budget.used).toBe(0);
});

test("a context passes from one engine's encoder to the other's", async () => {
  // Room for one encoder and the contexts: each writer takes it in turn,
  // giving it up, keeping its context, and taking one back, of the engine
  // that is on.
  const budget = new Budget(WASM_ENCODER_BYTES + 2 * WINDOW_BYTES);
  const msgs = conversation(1 << 18);
  const a = new BlockWriter(budget);
  const b = new BlockWriter(budget);
  const wires: Uint8Array[][] = [[], []];
  const sent: Uint8Array[][] = [[], []];
  for (let i = 0; i < 400; i++) {
    useWasm(i % 50 < 25);
    const [w, k] = i % 2 === 0 ? [a, 0] : [b, 1];
    const m = msgs[i]!;
    expect(w.plan(m.length, true)).toBeGreaterThan(m.length);
    wires[k]!.push(...w.block(m, true));
    sent[k]!.push(m);
  }
  a.close();
  b.close();
  for (const k of [0, 1]) {
    const { data, err } = await decodeAll(new BlockReader(source(concat(wires[k]!))));
    expect(err).toBeUndefined();
    expect(data).toEqual(concat(sent[k]!));
  }
});

test("the pools hold at most their bounds, then the JS engine works", () => {
  const encs = [];
  for (let i = 0; i < MAX_WASM_ENCODERS + 3; i++) encs.push(wasmEncoder());
  const decs = [];
  for (let i = 0; i < MAX_WASM_DECODERS + 3; i++) decs.push(wasmDecoder());
  // At most the bounds, live or kept: past them, none.
  expect(wasmCounts()).toEqual({ encoders: MAX_WASM_ENCODERS, decoders: MAX_WASM_DECODERS });
  expect(encs.slice(-3)).toEqual([undefined, undefined, undefined]);
  expect(decs.slice(-3)).toEqual([undefined, undefined, undefined]);
  // None free: a writer takes the JS engine's encoder.
  const budget = new Budget(4 << 20);
  const w = new BlockWriter(budget);
  w.plan(100, true);
  w.block(new Uint8Array(100), true);
  expect(budget.used).toBe(ENCODER_BYTES);
  w.close();
  for (const e of encs) e?.release();
  for (const d of decs) d?.release();
  // Given back, they are taken again, not made anew.
  const again = wasmEncoder();
  expect(again).toBeDefined();
  expect(wasmCounts().encoders).toBe(MAX_WASM_ENCODERS);
  again!.release();
});

test("with the engine off, the JS engine does the work", async () => {
  useWasm(false);
  expect(wasmAvailable()).toBe(false);
  const budget = new Budget(4 << 20);
  const w = new BlockWriter(budget);
  const m = conversation(1 << 12)[0]!;
  w.plan(m.length, true);
  const wire = concat(w.block(m, true));
  expect(budget.used).toBe(ENCODER_BYTES);
  const { data } = await decodeAll(new BlockReader(source(wire)));
  expect(data).toEqual(m);
});

test("a first block too large for the WebAssembly decoder's room goes to the JS one", async () => {
  // 100 KiB: room for the JS engine's context and a 64 KiB block's body,
  // not for the WebAssembly decoder's state and that body.
  const data = new Uint8Array(65536);
  for (let i = 0; i < data.length; i += 65536) crypto.getRandomValues(data.subarray(i, i + 65536));
  const w = new BlockWriter();
  w.noSkip = true;
  w.plan(data.length, true);
  const wire = concat(w.block(data, true));
  w.close();
  expect(wire[0]! & 1).toBe(0); // a deflate block
  const budget = new Budget(100 * 1024);
  const { data: got, err } = await decodeAll(new BlockReader(source(wire), budget));
  expect(err).toBeUndefined();
  expect(got).toEqual(data);
  expect(budget.used).toBe(0);
});

test("an encoder taken again from the pool works at the level asked", () => {
  const data = joined(conversation(1 << 16), 4096)[0]!.subarray(0, 4096);
  // Given back after a block of a burst (level 2), then taken again: its
  // next block, not a burst's, is at level 4, not 2.
  const first = wasmEncoder()!;
  const fast = first.block(data, true).length;
  first.release();
  const again = wasmEncoder()!;
  const slow = again.block(data, false).length;
  again.release();
  expect(slow).toBeLessThan(fast);
});
