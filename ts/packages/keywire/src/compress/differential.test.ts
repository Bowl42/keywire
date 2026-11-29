// The TypeScript decoder against the Go one, on the same inputs: random
// bytes, mutations of every shared vector, and encoder output mutated. Go
// decodes them in the interop peer's -inflate-oracle mode; any input the
// two decode differently, in data, refusal or the rule named, fails.
// Node only: it runs the peer.
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { expect, inject, test } from "vitest";
import vectors from "../../../../../testdata/vectors/compress/blocks.json";
import { CompressionError } from "../mux/codec.ts";
import type { Bytes } from "../noise/crypto.ts";
import { BlockReader, BlockWriter, encodeBlocks } from "./block.ts";
import { conversation, joined, protoLike } from "./test-synthetic.ts";
import { useWasm, wasmAvailable } from "./wasm.ts";

const node = typeof window === "undefined";

interface Result {
  refused: boolean;
  why?: string;
  len: number;
  sha256: string;
}

// rng is a deterministic generator (mulberry32).
function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function inputs(): Bytes[] {
  const r = rng(20261127);
  const int = (n: number) => Math.floor(r() * n);
  const bytes = (n: number) => Uint8Array.from({ length: n }, () => int(256));
  const out: Bytes[] = [];
  // Random bytes, and random bodies behind heads that parse.
  for (let i = 0; i < 1000; i++) out.push(bytes(int(300)));
  for (let i = 0; i < 1000; i++) {
    const size = 1 + int(200);
    const body = bytes(1 + int(size + 40));
    out.push(Uint8Array.of(...varint(size * 2), ...varint(body.length), ...body));
  }
  // Encoder output: many small messages in one context, some plain.
  const encoded: Bytes[] = [];
  for (let i = 0; i < 40; i++) {
    const w = new BlockWriter();
    const parts: Bytes[] = [];
    for (let j = 0; j < 1 + int(30); j++) {
      w.compress = int(5) !== 0;
      const text = `{"type":"delta","seq":${j},"text":"${"word ".repeat(int(40))}"}`;
      parts.push(w.encode(new TextEncoder().encode(text)));
    }
    encoded.push(join(parts));
  }
  const seeds = [...vectors.vectors.map((v) => hexToBytes(v.wire)), ...encoded].filter(
    (b) => b.length > 0 && b.length <= 1 << 20,
  );
  for (const s of seeds) out.push(s);
  // Mutations of each: bit flips, a byte inserted or deleted, truncation,
  // and two spliced.
  for (const s of seeds) {
    for (let k = 0; k < 40; k++) {
      const m = s.slice();
      const at = int(m.length);
      switch (k % 5) {
        case 0:
          m[at] = m[at]! ^ (1 << int(8));
          out.push(m);
          break;
        case 1:
          out.push(join([s.subarray(0, at), Uint8Array.of(int(256)), s.subarray(at)]));
          break;
        case 2:
          out.push(join([s.subarray(0, at), s.subarray(at + 1)]));
          break;
        case 3:
          out.push(s.subarray(0, at));
          break;
        default: {
          const o = seeds[int(seeds.length)]!;
          out.push(join([s.subarray(0, at), o.subarray(int(o.length))]));
        }
      }
    }
  }
  return out;
}

function varint(v: number): number[] {
  const out: number[] = [];
  while (v >= 0x80) {
    out.push((v & 0x7f) | 0x80);
    v = Math.floor(v / 128);
  }
  out.push(v);
  return out;
}

function join(parts: Bytes[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

// decode decodes wire with the TypeScript reader, fed in pieces.
async function decode(wire: Bytes, piece: number): Promise<Result> {
  let off = 0;
  const reader = new BlockReader(async () => {
    if (off >= wire.length) return null;
    const c = wire.subarray(off, Math.min(wire.length, off + piece));
    off += c.length;
    return c;
  });
  const parts: Bytes[] = [];
  let why: string | undefined;
  for (;;) {
    try {
      const c = await reader.read();
      if (c === null) break;
      parts.push(c.slice());
    } catch (e) {
      if (!(e instanceof CompressionError)) throw e;
      why = e.why;
      break;
    }
  }
  const data = join(parts);
  return {
    refused: why !== undefined,
    ...(why !== undefined && { why }),
    len: data.length,
    sha256: bytesToHex(sha256(data)),
  };
}

async function oracle(bin: string, all: Bytes[]): Promise<Result[]> {
  const { spawn } = await import("node:child_process");
  const child = spawn(bin, ["-inflate-oracle"], { stdio: ["pipe", "pipe", "inherit"] });
  const chunks: Buffer[] = [];
  child.stdout.on("data", (c: Buffer) => chunks.push(c));
  const done = new Promise<number | null>((resolve) => child.on("close", resolve));
  for (const w of all) {
    const len = new Uint8Array(4);
    new DataView(len.buffer).setUint32(0, w.length);
    child.stdin.write(len);
    child.stdin.write(w);
  }
  child.stdin.end();
  expect(await done).toBe(0);
  return Buffer.concat(chunks)
    .toString()
    .trim()
    .split("\n")
    .map((l) => JSON.parse(l) as Result);
}

test.skipIf(!node).each(["js", "wasm"] as const)(
  "the TypeScript (%s engine) and Go decoders agree on every input",
  async (engine) => {
    useWasm(engine === "wasm");
    if (engine === "wasm") expect(wasmAvailable()).toBe(true);
    const all = inputs();
    const go = await oracle(inject("peerBinary"), all);
    expect(go.length).toBe(all.length);
    let refused = 0;
    for (let i = 0; i < all.length; i++) {
      const ts = await decode(all[i]!, 1 + (i % 7) * 997);
      if (go[i]!.refused) refused++;
      const want = { ...go[i]! };
      if (!want.refused) delete want.why;
      // zlib names no rule: the WebAssembly engine refuses what Go
      // refuses, and decodes the same, the reason aside.
      if (engine === "wasm" && ts.refused) {
        delete want.why;
        delete ts.why;
      }
      expect(ts, `input ${i}: ${bytesToHex(all[i]!)}`).toEqual(want);
    }
    useWasm(true);
    // Both kinds were tried.
    expect(refused).toBeGreaterThan(all.length / 4);
    expect(all.length - refused).toBeGreaterThan(100);
  },
  120_000,
);

// encoderInputs are the messages of one stream direction for the
// byte-identical check, and the indexes before which the encoder resets.
function encoderInputs(): { msgs: Bytes[]; resets: number[]; fast: number[] } {
  const r = rng(77);
  const int = (n: number) => Math.floor(r() * n);
  const msgs: Bytes[] = [];
  const log = conversation(1 << 20);
  for (const m of log.slice(0, 2500)) msgs.push(m);
  for (const m of joined(log, 4096).slice(0, 120)) msgs.push(m);
  for (const m of protoLike(1 << 17).slice(0, 1500)) msgs.push(m);
  for (let i = 0; i < 200; i++)
    msgs.push(Uint8Array.from({ length: 1 + int(2000) }, () => int(256)));
  for (let i = 0; i < 60; i++) msgs.push(Uint8Array.of(int(256)));
  for (let i = 0; i < 6; i++) msgs.push(Uint8Array.from({ length: 65536 }, () => int(256)));
  for (let i = 0; i < 6; i++) msgs.push(new Uint8Array(65536).fill(int(256)));
  for (const m of joined(log, 65536).slice(0, 6)) msgs.push(m.subarray(0, 65536));
  for (let i = 0; i < 40; i++) msgs.push(new Uint8Array(1 + int(5000)).fill(int(256)));
  // Shuffle the kinds together, deterministically.
  for (let i = msgs.length - 1; i > 0; i--) {
    const j = int(i + 1);
    [msgs[i], msgs[j]] = [msgs[j]!, msgs[i]!];
  }
  const resets: number[] = [];
  for (let i = 1; i < msgs.length; i++) if (int(25) === 0) resets.push(i);
  const fast: number[] = [];
  for (let i = 0; i < msgs.length; i++) if (int(3) === 0) fast.push(i);
  return { msgs, resets, fast };
}

async function deflateOracle(
  bin: string,
  msgs: Bytes[],
  resets: number[],
  fast: number[],
): Promise<string[]> {
  const { spawn } = await import("node:child_process");
  const child = spawn(bin, ["-deflate-oracle"], { stdio: ["pipe", "pipe", "inherit"] });
  const chunks: Buffer[] = [];
  child.stdout.on("data", (c: Buffer) => chunks.push(c));
  const done = new Promise<number | null>((resolve) => child.on("close", resolve));
  const at = new Set(resets);
  const quick = new Set(fast);
  for (let i = 0; i < msgs.length; i++) {
    const len = new Uint8Array(4);
    const flags = (at.has(i) ? 0x80000000 : 0) | (quick.has(i) ? 0x40000000 : 0);
    new DataView(len.buffer).setUint32(0, (msgs[i]!.length | flags) >>> 0);
    child.stdin.write(len);
    child.stdin.write(msgs[i]!);
  }
  child.stdin.end();
  expect(await done).toBe(0);
  return Buffer.concat(chunks).toString().trim().split("\n");
}

test.skipIf(!node)(
  "the TypeScript encoder writes the Go encoder's blocks, byte for byte",
  async () => {
    const { msgs, resets, fast } = encoderInputs();
    const go = await deflateOracle(inject("peerBinary"), msgs, resets, fast);
    const ts = encodeBlocks(msgs, resets, fast);
    expect(go.length).toBe(msgs.length);
    for (let i = 0; i < msgs.length; i++) {
      const t = bytesToHex(ts[i]!);
      if (t !== go[i]) {
        expect(
          t,
          `message ${i} (${msgs[i]!.length} bytes, reset ${resets.includes(i)}, fast ${fast.includes(i)}): ${bytesToHex(msgs[i]!).slice(0, 400)}`,
        ).toBe(go[i]);
      }
    }
  },
  120_000,
);
