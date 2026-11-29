// Synthetic workloads for the compression perf tests.
import type { Bytes } from "../noise/crypto.ts";
import { Deflater } from "./deflate.ts";

export function prng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
  };
}

export const WORDS =
  "the a to of and in is it that for on with as this be are you function return error value file line test go type string int data stream message chunk buffer read write open close config limit default window session peer key node relay path frame record handler context result status request response json proto field index count size bytes const var if else for range nil true false import package struct interface method call client server connect accept dial timeout retry log debug info warn".split(
    " ",
  );

// zipf picks word i with weight 1/(i+2)^1.2, as the Go measurement did.
export function zipf(rand: () => number): () => string {
  const w = WORDS.map((_, i) => 1 / (i + 2) ** 1.2);
  const total = w.reduce((a, b) => a + b, 0);
  const cum: number[] = [];
  let acc = 0;
  for (const x of w) {
    acc += x / total;
    cum.push(acc);
  }
  return () => {
    const r = rand();
    let i = 0;
    while (cum[i]! < r) i++;
    return WORDS[i]!;
  };
}

// conversation makes a synthetic conversation log: streamed deltas of a
// few words, tool calls and results (code-like text, some repeated from far
// back), and user turns; JSON messages of about 130 bytes on average.
export function conversation(target: number): Bytes[] {
  const rand = prng(1);
  const word = zipf(rand);
  const enc = new TextEncoder();
  const text = (n: number) => {
    let s = "";
    while (s.length < n) s += `${word()} `;
    return s;
  };
  const session = `${Math.floor(rand() * 2 ** 32).toString(16)}-${Math.floor(rand() * 2 ** 32).toString(16)}`;
  const docs: string[] = [];
  const out: Bytes[] = [];
  let total = 0;
  let seq = 0;
  const add = (v: unknown) => {
    const b = enc.encode(JSON.stringify(v));
    out.push(b);
    total += b.length;
  };
  while (total < target) {
    const k = Math.floor(rand() * 10);
    if (k < 7) {
      for (let i = 0, n = 20 + Math.floor(rand() * 180); i < n; i++)
        add({ type: "delta", session, seq: ++seq, role: "assistant", text: text(4 + rand() * 40) });
    } else if (k < 9) {
      add({
        type: "tool_call",
        session,
        seq: ++seq,
        name: "read_file",
        args: { path: `/src/${word()}.go` },
      });
      let doc: string;
      if (docs.length && rand() < 1 / 3) doc = docs[Math.floor(rand() * docs.length)]!;
      else {
        const lines = [];
        for (let i = 0, n = 20 + Math.floor(rand() * 200); i < n; i++)
          lines.push("\t".repeat(Math.floor(rand() * 3)) + text(10 + rand() * 60));
        doc = lines.join("\n");
        docs.push(doc);
      }
      add({ type: "tool_result", session, seq: ++seq, output: doc });
    } else add({ type: "user", session, seq: ++seq, text: text(20 + rand() * 300) });
  }
  return out;
}

// protoLike makes tiny protobuf-shaped messages of about 38 bytes.
export function protoLike(target: number): Bytes[] {
  const rand = prng(3);
  const enc = new TextEncoder();
  const out: Bytes[] = [];
  let total = 0;
  for (let i = 0; total < target; i++) {
    const t = enc.encode(
      `${WORDS[Math.floor(rand() * 20)]} ${WORDS[Math.floor(rand() * WORDS.length)]} ${WORDS[Math.floor(rand() * WORDS.length)]}`,
    );
    const b = [0x0a, 16, ...Array.from({ length: 16 }, (_, j) => (j * 7) & 255), 0x10];
    for (let v = i; ; v = Math.floor(v / 128)) {
      if (v < 128) {
        b.push(v);
        break;
      }
      b.push((v & 127) | 128);
    }
    b.push(0x1a, t.length, ...t);
    const m = Uint8Array.from(b);
    out.push(m);
    total += m.length;
  }
  return out;
}

export function joined(msgs: Bytes[], size: number): Bytes[] {
  const out: Bytes[] = [];
  let cur: number[] = [];
  for (const m of msgs) {
    for (const b of m) cur.push(b);
    if (cur.length >= size) {
      out.push(Uint8Array.from(cur));
      cur = [];
    }
  }
  return out;
}

// incompressible are payloads that do not compress, as messages: random
// bytes in 16 KiB writes; VP9-like frames (a small header, an
// entropy-coded payload, a key frame every 30); and data already
// deflated, in 8 KiB writes.
export function incompressible(): Record<"random" | "vp9-like" | "deflated", Bytes[]> {
  const rand = prng(31);
  const rnd = (n: number): Bytes => {
    const b = new Uint8Array(n);
    for (let i = 0; i < n; i++) b[i] = Math.floor(rand() * 256);
    return b;
  };
  const random = Array.from({ length: 64 }, () => rnd(16 << 10));
  const vp9: Bytes[] = [];
  for (let i = 0; i < 120; i++) {
    const n = i % 30 === 0 ? 40000 : 2000 + Math.floor(rand() * 6000);
    const f = new Uint8Array(8 + n);
    f.set([0x82, 0x49, 0x83, 0x42, 0x00, i & 255, i >> 8, 0x01]);
    f.set(rnd(n), 8);
    vp9.push(f);
  }
  const deflated: Bytes[] = [];
  const d = new Deflater();
  d.reset();
  for (const m of joined(conversation(4 << 20), 60_000)) {
    const body = d.block(m);
    for (let off = 0; off < body.length; off += 8192)
      deflated.push(body.slice(off, Math.min(body.length, off + 8192)));
  }
  return { random, "vp9-like": vp9, deflated };
}
