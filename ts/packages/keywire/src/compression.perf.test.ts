// Prints what stream compression costs and saves, on synthetic data; run
// with `pnpm perf`. Codec alone, then over a pair of sessions with their
// framing, many small writes each awaited.
import { expect, test } from "vitest";
import { BlockReader, BlockWriter, Encoder } from "./compress/block.ts";
import { deflate } from "./compress/index.ts";
import { conversation, joined, protoLike } from "./compress/test-synthetic.ts";
import type { Stream } from "./mux/stream.ts";
import { testLinks } from "./mux/test-pair.ts";
import type { Bytes } from "./noise/crypto.ts";

function browser(): string {
  const ua = navigator.userAgent;
  return /Firefox/.test(ua)
    ? "firefox"
    : /Chrome/.test(ua)
      ? "chromium"
      : /Safari/.test(ua)
        ? "webkit"
        : "node";
}

const pct = (xs: number[], p: number) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length * p)]!;

test("codec: bytes, throughput and latency per message", { timeout: 300_000 }, async () => {
  const base = conversation(4 << 20);
  const sets: [string, Bytes[]][] = [
    ["json ~130 B", base],
    ["json 4 KiB", joined(base, 4096)],
    ["proto ~38 B", protoLike(2 << 20)],
  ];
  const rows: string[] = [];
  for (const [name, msgs] of sets) {
    const raw = msgs.reduce((n, m) => n + m.length, 0);
    const w = new BlockWriter();
    const blocks: Bytes[] = [];
    const encLat: number[] = [];
    let t = performance.now();
    for (const m of msgs) {
      const t0 = performance.now();
      blocks.push(w.encode(m));
      encLat.push(performance.now() - t0);
    }
    const encMs = performance.now() - t;
    const wire = blocks.reduce((n, b) => n + b.length, 0);
    let i = 0;
    const r = new BlockReader(async () => (i < blocks.length ? blocks[i++]! : null));
    const decLat: number[] = [];
    let got = 0;
    t = performance.now();
    for (;;) {
      const t0 = performance.now();
      const c = await r.read();
      if (!c) break;
      decLat.push(performance.now() - t0);
      got += c.length;
    }
    const decMs = performance.now() - t;
    expect(got).toBe(raw);
    rows.push(
      `${name.padEnd(12)} msgs ${String(msgs.length).padStart(6)} raw ${String(raw).padStart(8)} wire ${String(wire).padStart(8)} ratio ${(raw / wire).toFixed(2)}x  enc ${(raw / encMs / 1e3).toFixed(0)} MB/s p50 ${(pct(encLat, 0.5) * 1e3).toFixed(0)} us p99 ${(pct(encLat, 0.99) * 1e3).toFixed(0)} us  dec ${(raw / decMs / 1e3).toFixed(0)} MB/s p50 ${(pct(decLat, 0.5) * 1e3).toFixed(0)} us`,
    );
  }
  console.log(`PERF ${browser()} codec\n${rows.join("\n")}`);
});

test("codec: 64 KiB blocks of a burst, lazy and fast", { timeout: 300_000 }, () => {
  const base = conversation(4 << 20);
  const rows: string[] = [];
  for (const [name, msgs] of [
    ["json ~130 B", base],
    ["proto ~38 B", protoLike(2 << 20)],
  ] as [string, Bytes[]][]) {
    const blocks = joined(msgs, 65536).map((b) => b.subarray(0, 65536));
    const raw = blocks.reduce((n, b) => n + b.length, 0);
    for (const fast of [false, true]) {
      const e = new Encoder();
      e.reset();
      let wire = 0;
      const t = performance.now();
      for (const b of blocks) wire += e.block(b, fast).length;
      const ms = performance.now() - t;
      rows.push(
        `${name.padEnd(12)} ${fast ? "fast" : "lazy"} ${(raw / ms / 1e3).toFixed(0)} MB/s wire/data ${(wire / raw).toFixed(4)}`,
      );
    }
  }
  console.log(`PERF ${browser()} blocks\n${rows.join("\n")}`);
});

async function readAll(st: Stream): Promise<number> {
  let n = 0;
  for (let c = await st.read(); c; c = await st.read()) n += c.length;
  return n;
}

test("sessions: wire bytes and throughput of awaited small writes", {
  timeout: 300_000,
}, async () => {
  const msgs = conversation(2 << 20);
  const raw = msgs.reduce((n, m) => n + m.length, 0);
  const rows: string[] = [];
  for (const compress of [false, true]) {
    const { sessions, links } = testLinks({ serviceTimeoutMs: 5_000, compression: deflate });
    const [a, b] = sessions;
    const st = a.openServiceStream(0, compress);
    const peer = b.acceptStream().then(readAll);
    const t = performance.now();
    for (const m of msgs) await st.write(m);
    await st.closeWrite();
    expect(await peer).toBe(raw);
    const ms = performance.now() - t;
    rows.push(
      `${compress ? "compressed" : "plain     "} msgs ${msgs.length} raw ${raw} records ${links[0].bytes} (${(raw / links[0].bytes).toFixed(2)}x)  ${(raw / ms / 1e3).toFixed(1)} MB/s  ${((ms / msgs.length) * 1e3).toFixed(1)} us/msg`,
    );
    a.close();
  }
  console.log(
    `PERF ${browser()} sessions (records are plaintext before Noise, 16-byte tag each not counted)\n${rows.join("\n")}`,
  );
});

test("memory per stream direction", { timeout: 120_000 }, async () => {
  const mem = (
    globalThis as { process?: { memoryUsage(): { heapUsed: number; arrayBuffers: number } } }
  ).process;
  const gc = (globalThis as { gc?: () => void }).gc;
  if (!mem) return;
  const used = async () => {
    for (let i = 0; i < 3; i++) {
      gc?.();
      await new Promise((r) => setTimeout(r, 20));
    }
    const m = mem.memoryUsage();
    return m.heapUsed + m.arrayBuffers;
  };
  const msg = new TextEncoder().encode('{"type":"delta","seq":1,"text":"hello"}');
  const block = new BlockWriter().encode(msg);
  const n = 200;
  const readers: unknown[] = [];
  let before = await used();
  for (let i = 0; i < n; i++) {
    let done = false;
    const r = new BlockReader(async () => {
      if (done) return null;
      done = true;
      return block;
    });
    await r.read();
    readers.push(r);
  }
  const dec = ((await used()) - before) / n;
  const writers: unknown[] = [];
  before = await used();
  for (let i = 0; i < n; i++) {
    const w = new BlockWriter();
    w.encode(msg);
    writers.push(w);
  }
  const enc = ((await used()) - before) / n;
  expect(readers.length + writers.length).toBe(2 * n);
  console.log(
    `PERF node memory: encoder ${(enc / 1024).toFixed(0)} KiB, decoder ${(dec / 1024).toFixed(0)} KiB per stream direction${gc ? "" : " (no --expose-gc: approximate)"}`,
  );
});
