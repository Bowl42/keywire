import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { expect, test } from "vitest";
import vectors from "../../../../../testdata/vectors/compress/blocks.json";
import type { Bytes } from "../noise/crypto.ts";
import {
  BlockReader,
  BlockWriter,
  Budget,
  CompressionError,
  ENCODER_BYTES,
  encodeBlocks,
  plainBlock,
  WINDOW_BYTES,
} from "./block.ts";
import { conversation, incompressible, protoLike } from "./test-synthetic.ts";
import { useWasm } from "./wasm.ts";

// These tests are of the JS engine: its reasons for refusing, its sizes,
// its encoder's bytes. wasm.test.ts covers the WebAssembly one.
useWasm(false);

// source hands out data in pieces of the sizes given, cyclically.
function source(data: Bytes, sizes = [data.length || 1]) {
  let off = 0;
  let i = 0;
  return async () => {
    if (off >= data.length) return null;
    const n = Math.max(1, sizes[i++ % sizes.length]!);
    const c = data.subarray(off, off + n);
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
  return { data, err };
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

test("decodes and refuses the shared block vectors as Go does", async () => {
  for (const v of vectors.vectors as {
    name: string;
    wire: string;
    data?: string;
    data_sha256?: string;
    data_len?: number;
    refused?: boolean;
    why?: string;
  }[]) {
    // Whole, and a byte at a time: decoding does not depend on how the
    // data arrives.
    for (const sizes of [undefined, [1], [7, 3000]]) {
      const wire = hexToBytes(v.wire);
      const { data, err } = await decodeAll(new BlockReader(source(wire, sizes)));
      if (v.data_sha256) {
        expect(data.length, v.name).toBe(v.data_len);
        expect(bytesToHex(sha256(data)), v.name).toBe(v.data_sha256);
      } else expect(bytesToHex(data), v.name).toBe(v.data ?? "");
      if (v.refused) {
        expect(err, v.name).toBeInstanceOf(CompressionError);
        expect((err as CompressionError).why, v.name).toBe(v.why);
      } else expect(err, v.name).toBeUndefined();
    }
  }
});

function repetitive(rand: () => number, n: number): Bytes {
  const words = [
    '{"type":"delta",',
    '"seq":',
    '"text":"',
    "the ",
    "stream ",
    "chunk ",
    '"},',
    "\n",
  ];
  const enc = new TextEncoder();
  const out = new Uint8Array(n);
  let off = 0;
  while (off < n) {
    if (rand() < 0.125) out[off++] = Math.floor(rand() * 256);
    else {
      const w = enc.encode(words[Math.floor(rand() * words.length)]!);
      out.set(w.subarray(0, n - off), off);
      off += Math.min(w.length, n - off);
    }
  }
  return out;
}

function prng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
  };
}

test("round trips writes of every size, compressed or not, read in any pieces", async () => {
  const rand = prng(1);
  for (let round = 0; round < 8; round++) {
    const w = new BlockWriter();
    const wire: Uint8Array[] = [];
    const want: Uint8Array[] = [];
    for (let i = 0, n = 1 + Math.floor(rand() * 40); i < n; i++) {
      const kind = Math.floor(rand() * 4);
      let p: Bytes;
      if (kind === 0) p = repetitive(rand, 1 + Math.floor(rand() * 20));
      else if (kind === 1) p = repetitive(rand, 1 + Math.floor(rand() * 2000));
      else if (kind === 2) p = repetitive(rand, 1 + Math.floor(rand() * 150_000));
      else {
        p = new Uint8Array(1 + Math.floor(rand() * 70_000));
        for (let j = 0; j < p.length; j++) p[j] = Math.floor(rand() * 256);
      }
      w.compress = rand() < 0.75;
      wire.push(w.encode(p));
      want.push(p);
    }
    const sizes = round === 0 ? [1] : [1 + Math.floor(rand() * 5000), 13];
    const { data, err } = await decodeAll(new BlockReader(source(concat(wire), sizes)));
    expect(err).toBeUndefined();
    expect(bytesToHex(sha256(data))).toBe(bytesToHex(sha256(concat(want))));
  }
});

test("compresses repetitive messages with a context shared across blocks", () => {
  const w = new BlockWriter();
  const msg = new TextEncoder().encode(
    '{"type":"delta","session":"0123456789abcdef","text":"hello"}',
  );
  const first = w.encode(msg).length;
  const later = w.encode(msg).length;
  expect(later).toBeLessThan(first);
  expect(later).toBeLessThan(16);
});

test("writers past the budget take room from those used longest ago", async () => {
  const rand = prng(3);
  const limit = 2 * ENCODER_BYTES + 3 * WINDOW_BYTES;
  const budget = new Budget(limit);
  const n = 8;
  const writers = Array.from({ length: n }, () => new BlockWriter(budget));
  const wire: Uint8Array[][] = writers.map(() => []);
  const want: Uint8Array[][] = writers.map(() => []);
  for (let k = 0; k < 2000; k++) {
    const i = rand() < 0.75 ? Math.floor(rand() * 3) : Math.floor(rand() * n);
    const p = repetitive(rand, 1 + Math.floor(rand() * 300));
    wire[i]!.push(writers[i]!.encode(p));
    want[i]!.push(p);
    expect(budget.used).toBeLessThanOrEqual(limit);
  }
  for (let i = 0; i < n; i++) {
    const { data, err } = await decodeAll(new BlockReader(source(concat(wire[i]!))));
    expect(err).toBeUndefined();
    expect(data).toEqual(concat(want[i]!));
    writers[i]!.close();
  }
  expect(budget.used).toBe(0);
});

test("an encoder taken back from its context compresses as one kept", async () => {
  const rand = prng(4);
  const msgs = Array.from({ length: 1500 }, () => repetitive(rand, 20 + Math.floor(rand() * 200)));
  const kept = new BlockWriter();
  const budget = new Budget(ENCODER_BYTES + 2 * WINDOW_BYTES);
  const swapped = new BlockWriter(budget);
  const other = new BlockWriter(budget);
  let keptBytes = 0;
  const wire: Uint8Array[] = [];
  for (const m of msgs) {
    keptBytes += kept.encode(m).length;
    wire.push(swapped.encode(m));
    other.encode(m); // takes the encoder from swapped every time
  }
  const swappedBytes = wire.reduce((n, b) => n + b.length, 0);
  expect(swappedBytes).toBeLessThanOrEqual(keptBytes * 1.01);
  const { data, err } = await decodeAll(new BlockReader(source(concat(wire))));
  expect(err).toBeUndefined();
  expect(data).toEqual(concat(msgs));
});

test("an idle writer gives its encoder up, keeps its context, and takes one back", async () => {
  const rand = prng(6);
  const msgs = Array.from({ length: 400 }, () => repetitive(rand, 20 + Math.floor(rand() * 200)));
  const budget = new Budget(4 << 20, 30);
  const w = new BlockWriter(budget);
  const wire: Uint8Array[] = [];
  for (const m of msgs.slice(0, 200)) wire.push(w.encode(m));
  expect(budget.used).toBe(ENCODER_BYTES);
  const deadline = Date.now() + 2000;
  while (budget.used !== WINDOW_BYTES && Date.now() < deadline)
    await new Promise((r) => setTimeout(r, 5));
  expect(budget.used).toBe(WINDOW_BYTES);
  for (const m of msgs.slice(200)) wire.push(w.encode(m));
  expect(budget.used).toBe(ENCODER_BYTES);
  const { data, err } = await decodeAll(new BlockReader(source(concat(wire))));
  expect(err).toBeUndefined();
  expect(data).toEqual(concat(msgs));
  w.close();
  expect(budget.used).toBe(0);
});

test("an encoder taken before it wrote leaves no charge", () => {
  const budget = new Budget(ENCODER_BYTES);
  const w = new BlockWriter(budget);
  // plan takes an encoder; the block is never written, as when the stream
  // fails while waiting for credit.
  w.plan(10, true);
  expect(budget.used).toBe(ENCODER_BYTES);
  w.shrink(true);
  expect(budget.used).toBe(0);
  expect(budget.holders.has(w)).toBe(false);
  // Another writer gets the encoder; this one, writing again, takes it back.
  const other = new BlockWriter(budget);
  expect(other.encode(new TextEncoder().encode("abcd".repeat(50)))[0]! & 1).toBe(0);
  expect(w.encode(new TextEncoder().encode("abcd".repeat(50)))[0]! & 1).toBe(0);
  expect(budget.used).toBeLessThanOrEqual(ENCODER_BYTES);
});

test("goes plain without room for one encoder, and closed", () => {
  const msg = new TextEncoder().encode("abcd".repeat(100));
  const w = new BlockWriter(new Budget(ENCODER_BYTES - 1));
  expect(w.encode(msg)[0]! & 1).toBe(1);
  const roomy = new BlockWriter(new Budget(ENCODER_BYTES));
  const b = roomy.encode(msg);
  expect(b[0]! & 1).toBe(0);
  expect(b.length).toBeLessThan(50);
  roomy.close();
  expect(roomy.encode(msg)[0]! & 1).toBe(1);
});

test("the deflater round trips every kind of data, and resets with a dictionary", async () => {
  const rand = prng(5);
  for (let round = 0; round < 6; round++) {
    const msgs: Bytes[] = [];
    const resets: number[] = [];
    for (let i = 0, n = 1 + Math.floor(rand() * 30); i < n; i++) {
      const kind = Math.floor(rand() * 5);
      let p: Bytes;
      if (kind === 0) p = repetitive(rand, 1 + Math.floor(rand() * 20));
      else if (kind === 1) p = repetitive(rand, 1 + Math.floor(rand() * 3000));
      else if (kind === 2) p = repetitive(rand, 1 + Math.floor(rand() * 65536));
      else if (kind === 3) {
        p = new Uint8Array(1 + Math.floor(rand() * 65536));
        for (let j = 0; j < p.length; j++) p[j] = Math.floor(rand() * 256);
      } else p = new Uint8Array(1 + Math.floor(rand() * 65536)).fill(Math.floor(rand() * 256));
      msgs.push(p);
      if (rand() < 0.2) resets.push(i);
    }
    const { data, err } = await decodeAll(
      new BlockReader(source(concat(encodeBlocks(msgs, resets)))),
    );
    expect(err).toBeUndefined();
    expect(bytesToHex(sha256(data))).toBe(bytesToHex(sha256(concat(msgs))));
  }
});

test("a block cannot make more than its size, however small its body", async () => {
  // A fixed-Huffman block: "a" then matches of 258 at distance 1. Each
  // match is code 285 (11000101) and distance code 0 (00000).
  const bits: number[] = [0, 1, 0]; // BFINAL 0, type 1
  const code = (c: number, n: number) => {
    for (let i = n - 1; i >= 0; i--) bits.push((c >> i) & 1);
  };
  code(0x30 + 0x61, 8); // "a"
  for (let i = 0; i < 254; i++) {
    code(0b11000101, 8);
    code(0, 5);
  }
  code(0, 7); // end of block
  bits.push(0, 0, 0); // the sync flush's stored block header
  while (bits.length % 8) bits.push(0);
  const body = new Uint8Array(bits.length / 8);
  bits.forEach((b, i) => {
    body[i >> 3]! |= b << (i & 7);
  });
  expect(body.length).toBeLessThan(500);
  const block = (size: number) => {
    const head = [];
    for (let v = size * 2; ; v = Math.floor(v / 128)) {
      if (v < 128) {
        head.push(v);
        break;
      }
      head.push((v & 127) | 128);
    }
    const len = [];
    for (let v = body.length; ; v = Math.floor(v / 128)) {
      if (v < 128) {
        len.push(v);
        break;
      }
      len.push((v & 127) | 128);
    }
    return concat([Uint8Array.from(head), Uint8Array.from(len), body]);
  };
  // 1 + 254 * 258 = 65533 bytes, up to the largest block.
  const made = 1 + 254 * 258;
  const ok = await decodeAll(new BlockReader(source(block(made))));
  expect(ok.err).toBeUndefined();
  expect(ok.data.length).toBe(made);
  const bomb = await decodeAll(new BlockReader(source(block(1000))));
  expect((bomb.err as CompressionError).why).toBe("distance");
  expect(bomb.data.length).toBe(0);
});

// deflatedShare writes msgs and returns the share of their data that went
// in deflate blocks, checking it all decodes.
async function deflatedShare(msgs: Bytes[]): Promise<number> {
  const w = new BlockWriter();
  const wire: Uint8Array[] = [];
  let raw = 0;
  let def = 0;
  for (const m of msgs) {
    const b = w.encode(m);
    if ((b[0]! & 1) === 0) def += m.length;
    raw += m.length;
    wire.push(b);
  }
  const { data, err } = await decodeAll(new BlockReader(source(concat(wire))));
  expect(err).toBeUndefined();
  expect(data).toEqual(concat(msgs));
  return def / raw;
}

test("data that does not compress goes plain, probed now and then; JSON never", async () => {
  const inc = incompressible();
  // About 1 MB each: the probes are a fifth of it at most; on a long
  // stream, 16 KiB of every 1 MiB.
  for (const name of ["random", "vp9-like", "deflated"] as const)
    expect(await deflatedShare(inc[name]), name).toBeLessThan(0.25);
  expect(await deflatedShare(conversation(1 << 20))).toBe(1);
  expect(await deflatedShare(protoLike(1 << 19))).toBe(1);
});

test("a plain block planned but not sent does not use up the plain run", () => {
  const rnd = incompressible().random;
  const w = new BlockWriter();
  w.encode(rnd[0]!); // 16 KiB sampled: the next 64 KiB go plain
  // Planned while waiting for credit, never written.
  for (let i = 0; i < 8; i++) w.plan(rnd[1]!.length, true);
  expect(w.encode(rnd[2]!)[0]! & 1).toBe(1);
});

test("plain blocks carry data as it is", async () => {
  const { data } = await decodeAll(new BlockReader(source(plainBlock(Uint8Array.of(1, 2, 3)))));
  expect([...data]).toEqual([1, 2, 3]);
});
