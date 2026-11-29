// Measurements for the memory compressing streams hold; run with `pnpm
// perf`. How many streams a State client holds, what an encoder and an
// idle decoder hold, what resetting an encoder with its context costs, and
// the bytes per row of 20 streams writing in turn under a budget.
import { expect, test } from "vitest";
import { testLinks } from "../mux/test-pair.ts";
import type { Bytes } from "../noise/crypto.ts";
import { device } from "../state/test-links.ts";
import { TestNode } from "../state/test-node.ts";
import { BlockReader, BlockWriter, Budget, ENCODER_BYTES, encodeBlocks } from "./block.ts";
import { Deflater } from "./deflate.ts";
import { deflate } from "./index.ts";
import { conversation, incompressible, prng, protoLike } from "./test-synthetic.ts";

const node = typeof process !== "undefined" && !!process.versions?.node;

test.runIf(node)("streams a State client holds on its connection", async () => {
  for (const logs of [0, 5]) {
    const n = new TestNode();
    const d = await device({ collections: [] }, "member");
    await d.state.ready();
    const r = d.state.node(n.key);
    n.link(d.ext, "member", deflate);
    await expect.poll(() => r.state).toBe("connected");
    const mirrors: ReturnType<typeof r.mirror>[] = [];
    for (let i = 0; i < 20; i++) {
      n.put(`c${i}`, "a", "1");
      mirrors.push(r.mirror(`c${i}`));
    }
    for (let i = 0; i < logs; i++) {
      n.append(`l${i}`, "x");
      r.log(`l${i}`, { entries: () => {} });
    }
    await expect.poll(() => mirrors.every((m) => m.synced)).toBe(true);
    await new Promise((res) => setTimeout(res, 50));
    const streams = n.streams();
    const compressed = n.served.filter((s) => s.compressed).length;
    console.log(
      `PERF streams: 20 mirrors + ${logs} logs -> ${streams.join(",")} open streams on the connection, ${compressed} of ${n.served.length} requests asking for compression`,
    );
    await d.state.close();
  }
});

async function heapPer(make: () => unknown, n = 200): Promise<number | undefined> {
  const mem = (
    globalThis as { process?: { memoryUsage(): { heapUsed: number; arrayBuffers: number } } }
  ).process;
  const gc = (globalThis as { gc?: () => void }).gc;
  if (!mem || !gc) return undefined;
  const used = async () => {
    for (let i = 0; i < 3; i++) {
      gc();
      await new Promise((r) => setTimeout(r, 10));
    }
    const m = mem.memoryUsage();
    return m.heapUsed + m.arrayBuffers;
  };
  const keep: unknown[] = [];
  const before = await used();
  for (let i = 0; i < n; i++) keep.push(make());
  const per = ((await used()) - before) / n;
  expect(keep.length).toBe(n);
  return per;
}

test("encoder and idle decoder memory, reset with a dictionary", { timeout: 120_000 }, async () => {
  const msgs = conversation(200_000);
  const enc = await heapPer(() => {
    const w = new BlockWriter();
    w.encode(msgs[0]!);
    return w;
  });
  const blocks = encodeBlocks(msgs.slice(0, 50));
  const dec = await heapPer(() => {
    let i = 0;
    const r = new BlockReader(async () => (i < blocks.length ? blocks[i++]! : null));
    void (async () => {
      for (let k = 0; k < 50; k++) await r.read();
    })();
    return r;
  }, 100);
  const dict = new Uint8Array(32768);
  let off = 0;
  for (const m of msgs) {
    if (off >= dict.length) break;
    dict.set(m.subarray(0, dict.length - off), off);
    off += m.length;
  }
  const d = new Deflater();
  const n = 500;
  let t = performance.now();
  for (let i = 0; i < n; i++) d.reset(dict);
  const reset = ((performance.now() - t) * 1000) / n;
  t = performance.now();
  for (let i = 0; i < n; i++) d.block(msgs[100 + (i % 100)]!);
  const kept = ((performance.now() - t) * 1000) / n;
  console.log(
    `PERF memory: ENCODER_BYTES ${(ENCODER_BYTES / 1024).toFixed(0)} KiB, encoder heap ${enc === undefined ? "n/a" : `${(enc / 1024).toFixed(0)} KiB`}, idle decoder heap ${dec === undefined ? "n/a" : `${(dec / 1024).toFixed(1)} KiB`}; reset with 32 KiB dictionary ${reset.toFixed(1)} µs, a small block on a kept encoder ${kept.toFixed(1)} µs`,
  );
});

// row is a synthetic row of a streamed conversation, as Go's jsonRow.
const row = (i: number) =>
  new TextEncoder().encode(
    `{"type":"message","seq":${i},"role":"assistant","text":"part ${i % 11} of a synthetic reply, repeated as replies are"}`,
  );

test("20 streams writing in turn under a budget", { timeout: 120_000 }, async () => {
  const streams = 20;
  const rounds = 50;
  for (const budget of [0, 4 * ENCODER_BYTES, 1 << 20, 4 << 20]) {
    const { sessions, links } = testLinks(
      {
        compression: deflate,
        compressionMemory: Math.max(budget, 1),
        maxStreams: 64,
        acceptBacklog: 64,
      },
      { compression: deflate, maxStreams: 64, acceptBacklog: 64 },
    );
    const [a, b] = sessions;
    const sts = Array.from({ length: streams }, () => a.openServiceStream(0, budget > 0));
    const peers = [];
    for (let i = 0; i < streams; i++) {
      await sts[i]!.write(row(i));
      peers.push(await b.acceptStream());
      await peers[i]!.read();
    }
    await new Promise((r) => setTimeout(r, 10));
    const before = links[0].bytes;
    let raw = 0;
    const t = performance.now();
    for (let r = 0; r < rounds; r++) {
      for (let i = 0; i < streams; i++) {
        const m = row(r * streams + i);
        raw += m.length;
        await sts[i]!.write(m);
        await peers[i]!.read();
      }
    }
    const ms = performance.now() - t;
    await new Promise((r) => setTimeout(r, 10));
    const wire = (links[0].bytes - before) / (rounds * streams);
    console.log(
      `PERF 20 streams, ${budget === 0 ? "uncompressed" : `budget ${(budget / 1024).toFixed(0)} KiB`}: ${(raw / (rounds * streams)).toFixed(1)} raw bytes per row, ${wire.toFixed(1)} on the wire, ${((ms * 1000) / (rounds * streams)).toFixed(1)} µs per row, ${(a.compressionUsed / 1024).toFixed(0)} KiB held`,
    );
    for (const st of sts) st.reset(0);
  }
});

// 20 streams writing in bursts of 10 to 50 small JSON messages, three
// taking most bursts, sharing one budget; gaps between bursts excluded
// from the time.
test("streams writing in interleaved bursts under a budget", async () => {
  const streams = 20;
  const bursts = 400;
  const logs = Array.from({ length: streams }, () => conversation(200_000));
  const rows: string[] = [];
  for (const c of [
    { name: "live, no budget", limit: 0, idle: 0, gap: 0 },
    { name: "1 MiB", limit: 1 << 20, idle: 0, gap: 0 },
    { name: "4 MiB", limit: 4 << 20, idle: 0, gap: 0 },
    { name: "4 MiB, no idle release, 3ms gaps", limit: 4 << 20, idle: 0, gap: 3 },
    { name: "4 MiB, idle 2ms, 3ms gaps", limit: 4 << 20, idle: 2, gap: 3 },
  ]) {
    const rand = prng(1);
    const budget = c.limit ? new Budget(c.limit, c.idle) : undefined;
    const ws = Array.from({ length: streams }, () => new BlockWriter(budget));
    const pos = new Array<number>(streams).fill(0);
    let raw = 0;
    let wire = 0;
    let msgs = 0;
    let busy = 0;
    for (let b = 0; b < bursts; b++) {
      let s = Math.floor(rand() * streams);
      if (rand() < 0.7) s = Math.floor(rand() * 3);
      const n = 10 + Math.floor(rand() * 41);
      const t0 = performance.now();
      for (let i = 0; i < n; i++) {
        const log = logs[s]!;
        const m = log[pos[s]! % log.length]!;
        pos[s]!++;
        wire += ws[s]!.encode(m).length;
        raw += m.length;
        msgs++;
      }
      busy += performance.now() - t0;
      if (c.gap) await new Promise((r) => setTimeout(r, c.gap));
    }
    if (c.idle) await new Promise((r) => setTimeout(r, 4 * c.idle + 10));
    const held = budget ? budget.used : streams * ENCODER_BYTES;
    rows.push(
      `${c.name.padEnd(36)} ratio ${(raw / wire).toFixed(2)}x  held ${Math.round(held / 1024)} KiB  ${((busy * 1000) / msgs).toFixed(1)} µs/msg`,
    );
    for (const w of ws) w.close();
  }
  console.log(`PERF interleaved\n${rows.join("\n")}`);
});

// Each payload a message at a time, deflating everything or skipping what
// does not compress: MB/s is the CPU it takes, ratio what the wire saves.
test("skipping data that does not compress", () => {
  const sets: Record<string, Bytes[]> = {
    ...incompressible(),
    "json ~130 B": conversation(2 << 20),
    "proto ~38 B": protoLike(1 << 20),
  };
  const rows: string[] = [];
  for (const [name, msgs] of Object.entries(sets)) {
    for (const skip of [false, true]) {
      const w = new BlockWriter();
      w.noSkip = !skip;
      let raw = 0;
      let wire = 0;
      const t0 = performance.now();
      for (const m of msgs) {
        wire += w.encode(m).length;
        raw += m.length;
      }
      const ms = performance.now() - t0;
      rows.push(
        `${name.padEnd(12)} ${skip ? "skip  " : "always"} ${(raw / ms / 1000).toFixed(0).padStart(5)} MB/s  ratio ${(raw / wire).toFixed(4)}`,
      );
    }
  }
  console.log(`PERF skip\n${rows.join("\n")}`);
});
