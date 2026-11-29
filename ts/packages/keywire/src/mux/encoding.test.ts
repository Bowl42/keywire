import { expect, test } from "vitest";
import { ENCODER_BYTES, WINDOW_BYTES } from "../compress/block.ts";
import { deflate } from "../compress/index.ts";
import {
  useWasm,
  WASM_DECODER_BYTES,
  WASM_ENCODER_BYTES,
  wasmAvailable,
} from "../compress/wasm.ts";
import type { Bytes } from "../noise/crypto.ts";
import type { Compression } from "./codec.ts";
import { CompressionError, CompressionMemoryError, MAX_BLOCK } from "./codec.ts";
import { ProtocolError, ResetError, WriteQueueFull } from "./errors.ts";
import { CODE_CANCEL, STREAM_WINDOW } from "./frame.ts";
import type { Session } from "./session.ts";
import type { Stream } from "./stream.ts";
import { testLinks, testPair } from "./test-pair.ts";

// What a writer's encoder and a reader's context count, by the engine in
// use (the WebAssembly one where it loads).
const encoderBytes = () => (wasmAvailable() ? WASM_ENCODER_BYTES : ENCODER_BYTES);
const contextBytes = () => (wasmAvailable() ? WASM_DECODER_BYTES : WINDOW_BYTES);

const routed = { serviceTimeoutMs: 5_000 };
const enc = { ...routed, compression: deflate };

async function readAll(st: Stream): Promise<Uint8Array> {
  const parts: Uint8Array[] = [];
  for (let c = await st.read(); c; c = await st.read()) parts.push(c.slice());
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

const text = (n: number) =>
  new TextEncoder().encode(
    Array.from({ length: n }, (_, i) => `{"type":"delta","seq":${i},"text":"chunk"}\n`).join(""),
  );

test("a compressed stream carries data both ways, compressed on the wire", async () => {
  const { sessions, links } = testLinks(enc);
  const [a, b] = sessions;
  const st = a.openServiceStream(0, true);
  expect(st.compressed).toBe(true);
  const msg = text(2000);
  await st.write(msg);
  await st.closeWrite();
  const peer = await b.acceptStream();
  expect(peer.compressed).toBe(true);
  expect(await readAll(peer)).toEqual(msg);
  await peer.write(msg);
  await peer.closeWrite();
  expect(await readAll(st)).toEqual(msg);
  // Both directions together, framing and all, far below the data.
  expect(links[0].bytes + links[1].bytes).toBeLessThan(msg.length / 4);
});

test("a stream not asking for compression has encoding 0", async () => {
  const [a, b] = testPair(enc);
  const st = a.openServiceStream(0);
  await st.write(Uint8Array.of(9));
  await st.closeWrite();
  const peer = await b.acceptStream();
  expect(peer.compressed).toBe(false);
  expect([...(await readAll(peer))]).toEqual([9]);
});

test("without the feature, asking for compression opens a plain stream", async () => {
  const [a, b] = testPair(routed);
  const st = a.openServiceStream(0, true);
  expect(st.compressed).toBe(false);
  await st.write(Uint8Array.of(7, 8));
  await st.closeWrite();
  const peer = await b.acceptStream();
  expect(peer.compressed).toBe(false);
  expect([...(await readAll(peer))]).toEqual([7, 8]);
});

test("core services carry no encoding byte and are never compressed", async () => {
  const [a, b] = testPair(enc);
  const got = Promise.withResolvers<Stream>();
  b.registerService(1, (st) => got.resolve(st));
  const st = a.openServiceStream(1, true);
  expect(st.compressed).toBe(false);
  await st.write(Uint8Array.of(0x42));
  await st.closeWrite();
  const peer = await got.promise;
  expect(peer.compressed).toBe(false);
  expect([...(await readAll(peer))]).toEqual([0x42]);
});

test("extension services carry the encoding byte", async () => {
  const [a, b] = testPair(enc);
  const got = Promise.withResolvers<Stream>();
  b.registerService(200, (st) => got.resolve(st));
  const st = a.openServiceStream(200, true);
  await st.write(text(10));
  await st.closeWrite();
  const peer = await got.promise;
  expect(peer.compressed).toBe(true);
  expect(await readAll(peer)).toEqual(text(10));
});

// rawOpener opens streams on a session without the feature, to write the
// stream's first bytes by hand to one with it.
function raw(): [Session, Session] {
  return testPair(routed, enc);
}

test("an encoding byte in a frame of its own still routes the stream", async () => {
  const [a, b] = raw();
  const st = a.openServiceStream(0);
  await new Promise((r) => setTimeout(r, 10));
  await st.write(Uint8Array.of(0));
  await st.write(Uint8Array.of(5));
  await st.closeWrite();
  const peer = await b.acceptStream();
  expect(peer.compressed).toBe(false);
  expect([...(await readAll(peer))]).toEqual([5]);
});

test("an unknown encoding byte is a protocol error", async () => {
  const [a, b] = raw();
  const st = a.openServiceStream(0);
  await st.write(Uint8Array.of(2));
  expect(await b.closed).toBeInstanceOf(ProtocolError);
});

test("a malformed block resets the stream with code 0 and fails its reads", async () => {
  const [a, b] = raw();
  const st = a.openServiceStream(0);
  // Encoding 1, then a deflate block of size 1 and a body of BFINAL set.
  await st.write(Uint8Array.of(1, 2, 1, 0x03));
  const peer = await b.acceptStream();
  expect(peer.compressed).toBe(true);
  await expect(peer.read()).rejects.toBeInstanceOf(CompressionError);
  await expect(peer.read()).rejects.toBeInstanceOf(CompressionError);
  const reset = await st.read().catch((e) => e);
  expect(reset).toBeInstanceOf(ResetError);
  expect((reset as ResetError).code).toBe(CODE_CANCEL);
});

test("write compression can be turned off per direction, and goes plain", async () => {
  const { sessions, links } = testLinks(enc);
  const [a, b] = sessions;
  const st = a.openServiceStream(0, true);
  st.setWriteCompression(false);
  const msg = text(500);
  await st.write(msg);
  await st.closeWrite();
  const peer = await b.acceptStream();
  expect(await readAll(peer)).toEqual(msg);
  expect(links[0].bytes).toBeGreaterThan(msg.length);
  expect(a.compressionUsed).toBe(0);
});

// readN reads n bytes of st.
async function readN(st: Stream, n: number): Promise<Uint8Array> {
  const out = new Uint8Array(n);
  for (let off = 0; off < n; ) {
    const c = await st.read();
    if (!c) throw new Error("stream ended early");
    out.set(c, off);
    off += c.length;
  }
  return out;
}

test("streams share a connection's compression memory, handing encoders on", async () => {
  // Room for one encoder and one context: the two streams take the
  // encoder in turn, and every block is still deflated.
  const { sessions, links } = testLinks({
    ...enc,
    compressionMemory: ENCODER_BYTES + WINDOW_BYTES,
  });
  const [a, b] = sessions;
  const msg = text(500);
  const first = a.openServiceStream(0, true);
  const second = a.openServiceStream(0, true);
  await first.write(msg);
  await second.write(msg);
  const p1 = await b.acceptStream();
  const p2 = await b.acceptStream();
  expect(await readN(p1, msg.length)).toEqual(msg);
  expect(await readN(p2, msg.length)).toEqual(msg);
  for (let i = 0; i < 4; i++) {
    const before = links[0].bytes;
    await first.write(msg);
    await second.write(msg);
    // What arrived is what was sent: each block's bytes are counted.
    expect(await readN(p1, msg.length)).toEqual(msg);
    expect(await readN(p2, msg.length)).toEqual(msg);
    expect(links[0].bytes - before).toBeLessThan(msg.length);
    expect(a.compressionUsed).toBeLessThanOrEqual(ENCODER_BYTES + WINDOW_BYTES);
  }
  await first.closeWrite();
  await second.closeWrite();
  expect(await p1.read()).toBeNull();
  expect(await p2.read()).toBeNull();
  // Closing the write sides gives the memory back.
  expect(a.compressionUsed).toBe(0);
});

test("with no room for an encoder, blocks go plain", async () => {
  const { sessions, links } = testLinks({ ...enc, compressionMemory: ENCODER_BYTES - 1 });
  const [a, b] = sessions;
  const msg = text(500);
  const st = a.openServiceStream(0, true);
  await st.write(msg);
  await st.closeWrite();
  expect(await readAll(await b.acceptStream())).toEqual(msg);
  expect(links[0].bytes).toBeGreaterThan(msg.length);
});

// counting wraps deflate, counting the data each block it encodes carries.
function counting(): { codec: Compression; encoded: { blocks: number; bytes: number } } {
  const encoded = { blocks: 0, bytes: 0 };
  const codec: Compression = {
    reader: (src, budget) => deflate.reader(src, budget),
    budget: (limit, idleMs) => deflate.budget(limit, idleMs),
    writer: (budget) => {
      const w = deflate.writer(budget);
      return {
        plan: (size, compress) => w.plan(size, compress),
        block: (chunk, creditAtOnce) => {
          encoded.blocks++;
          encoded.bytes += chunk.length;
          return w.block(chunk, creditAtOnce);
        },
        close: () => w.close(),
      };
    },
  };
  return { codec, encoded };
}

function random(n: number): Bytes {
  const b = new Uint8Array(n);
  for (let i = 0; i < n; i += 65536) crypto.getRandomValues(b.subarray(i, Math.min(n, i + 65536)));
  return b;
}

test("a compressed write is encoded only as far as credit goes", async () => {
  const { codec, encoded } = counting();
  const [a, b] = testPair({ ...routed, compression: codec });
  const st = a.openServiceStream(0, true);
  const big = random(5 * STREAM_WINDOW);
  // The peer reads nothing yet: the stream's credit is its window.
  const writing = st.write(big);
  await new Promise((r) => setTimeout(r, 20));
  expect(encoded.bytes).toBeLessThanOrEqual(STREAM_WINDOW);
  expect(encoded.bytes).toBeGreaterThan(STREAM_WINDOW - 3 * MAX_BLOCK);
  const peer = await b.acceptStream();
  const got = readAll(peer);
  await writing;
  await st.closeWrite();
  expect(await got).toEqual(big);
  expect(encoded.blocks).toBe(Math.ceil(big.length / MAX_BLOCK));
});

test("compressed writes keep their order and the mode they were called with", async () => {
  const [a, b] = testPair(enc);
  const st = a.openServiceStream(0, true);
  const parts: Bytes[] = [];
  const writes: Promise<void>[] = [];
  // The first fills the window, so the rest wait, toggling as they go.
  for (let i = 0; i < 40; i++) {
    const p = i % 3 === 0 ? random(100_000 + i) : text(1 + i * 13);
    st.setWriteCompression(i % 2 === 0);
    parts.push(p);
    writes.push(st.write(p));
  }
  const peer = await b.acceptStream();
  const got = readAll(peer);
  await Promise.all(writes);
  await st.closeWrite();
  const want = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    want.set(p, off);
    off += p.length;
  }
  expect(await got).toEqual(want);
});

test("a secret written with compression off stays plain however long it waits", async () => {
  const { sessions, links } = testLinks({ ...enc, writeQueue: 4 * STREAM_WINDOW });
  const [a, b] = sessions;
  const st = a.openServiceStream(0, true);
  const w1 = st.write(random(2 * STREAM_WINDOW));
  st.setWriteCompression(false);
  const secret = new TextEncoder().encode("a secret, sent as it is");
  const w2 = st.write(secret);
  st.setWriteCompression(true);
  const c = st.closeWrite();
  const peer = await b.acceptStream();
  const all = readAll(peer);
  await Promise.all([w1, w2, c, all]);
  // The secret's plain block: its head and the secret, as they are.
  const head = secret.length * 2 + 1;
  expect(links[0].bytes).toBeGreaterThan(0);
  const wire = links[0].log;
  const at = indexOf(wire, Uint8Array.of(head, ...secret));
  expect(at).toBeGreaterThan(0);
});

function indexOf(hay: Uint8Array, needle: Uint8Array): number {
  outer: for (let i = 0; i + needle.length <= hay.length; i++) {
    for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer;
    return i;
  }
  return -1;
}

test("the write queue bounds compressed writes as it does plain ones", async () => {
  const outcome = async (compress: boolean) => {
    const [a, b] = testPair({ ...enc, writeQueue: 10_000 });
    const st = a.openServiceStream(0, compress);
    expect(st.compressed).toBe(compress);
    await st.write(random(STREAM_WINDOW / 2));
    const peer = await b.acceptStream();
    const writes: Promise<void>[] = [];
    // A write waiting alone, then small ones queued behind it.
    writes.push(st.write(random(STREAM_WINDOW)));
    for (let i = 0; i < 300; i++) writes.push(st.write(new Uint8Array(100)));
    const results = await Promise.allSettled(writes);
    void readAll(peer).catch(() => {});
    return results.map((r) =>
      r.status === "fulfilled" ? "ok" : r.reason instanceof WriteQueueFull ? "full" : "reset",
    );
  };
  const plain = await outcome(false);
  const compressed = await outcome(true);
  // The write waiting alone holds the queue: the next one is refused.
  expect(plain.indexOf("full")).toBe(1);
  expect(compressed).toEqual(plain);
});

test("the compressed writes of one task share a block, of at most 64 KiB", async () => {
  const { codec, encoded } = counting();
  const [a, b] = testPair({ ...routed, compression: codec });
  const st = a.openServiceStream(0, true);
  const msg = text(3);
  // Awaited one by one, all in one task: one block.
  for (let i = 0; i < 100; i++) await st.write(msg);
  const peer = await b.acceptStream();
  expect(await readN(peer, 100 * msg.length)).toHaveLength(100 * msg.length);
  expect(encoded.blocks).toBe(1);
  // A burst past a block: full blocks, encoded as the stage fills.
  const before = encoded.blocks;
  const n = Math.ceil((3 * MAX_BLOCK) / msg.length);
  for (let i = 0; i < n; i++) await st.write(msg);
  expect(encoded.blocks - before).toBe(3);
  expect(await readN(peer, n * msg.length)).toHaveLength(n * msg.length);
  expect(encoded.blocks - before).toBe(Math.ceil((n * msg.length) / MAX_BLOCK));
  // A lone write goes at the next flush, whatever follows.
  await st.write(msg);
  expect(await readN(peer, msg.length)).toEqual(msg);
  await st.closeWrite();
  expect(await peer.read()).toBeNull();
});

test("a stage counts in the connection's compression memory, or writes go at once", async () => {
  const msg = text(3);
  // Room: the stage counts while it gathers, and no longer once sent.
  {
    const [a, b] = testPair(enc);
    const st = a.openServiceStream(0, true);
    await st.write(msg);
    // Gathered, not yet encoded: the encoder is taken as the stage is.
    expect(a.compressionUsed).toBe(MAX_BLOCK);
    const peer = await b.acceptStream();
    expect(await readN(peer, msg.length)).toEqual(msg);
    expect(a.compressionUsed).toBe(encoderBytes());
  }
  // Room for an encoder only: no stage, a block a write.
  const { codec, encoded } = counting();
  const [a, b] = testPair({ ...routed, compression: codec, compressionMemory: ENCODER_BYTES });
  const st = a.openServiceStream(0, true);
  for (let i = 0; i < 10; i++) await st.write(msg);
  expect(encoded.blocks).toBe(10);
  expect(a.compressionUsed).toBeLessThanOrEqual(ENCODER_BYTES);
  const peer = await b.acceptStream();
  expect(await readN(peer, 10 * msg.length)).toHaveLength(10 * msg.length);
});

test("a decoding direction counts in the connection's compression memory", async () => {
  const [a, b] = testPair(enc);
  const st = a.openServiceStream(0, true);
  const msg = text(200);
  await st.write(msg);
  const peer = await b.acceptStream();
  expect(await readN(peer, msg.length)).toEqual(msg);
  // Decoded, more may come: the context counts.
  expect(b.compressionUsed).toBe(contextBytes());
  // Closed and all taken: nothing more can come, and it goes.
  await st.closeWrite();
  expect(await peer.read()).toBeNull();
  expect(b.compressionUsed).toBe(0);
});

test("a stream with no room to decode is refused with code 1", async () => {
  const [a, b] = testPair(enc, { compressionMemory: 20_000 });
  const st = a.openServiceStream(0, true);
  await st.write(text(200));
  const peer = await b.acceptStream();
  await expect(peer.read()).rejects.toBeInstanceOf(CompressionMemoryError);
  await expect(st.read()).rejects.toSatisfy(
    (e) => e instanceof ResetError && (e as ResetError).code === 1,
  );
  // The connection carries on.
  const plain = a.openServiceStream(0);
  await plain.write(Uint8Array.of(7));
  await plain.closeWrite();
  expect([...(await readAll(await b.acceptStream()))]).toEqual([7]);
});

test("decoding state goes with streams reset, failed or closed", async () => {
  const [a, b] = testPair(enc);
  const msg = text(50);
  // 200 streams, each with one block read, then reset by the peer, reset
  // here, closed here, or closed by the peer and left: more than the bound
  // holds contexts for.
  for (let i = 0; i < 200; i++) {
    const st = a.openServiceStream(0, true);
    await st.write(msg);
    const peer = await b.acceptStream();
    expect(await readN(peer, msg.length)).toEqual(msg);
    if (i % 4 === 0) st.reset(1);
    else if (i % 4 === 1) peer.reset(1);
    else if (i % 4 === 2) {
      await peer.close();
      st.reset(1);
    } else {
      // Closed by the peer once all is read, and here: never read to its
      // end here.
      await st.closeWrite();
      await peer.closeWrite();
      await st.read();
    }
    // A read waiting as the stream ends fails with the stream's error.
    if (i % 4 === 0) await expect(peer.read()).rejects.toBeInstanceOf(ResetError);
    await new Promise((r) => setTimeout(r, 0));
  }
  expect(b.compressionUsed).toBe(0);
});

// A read under way when the peer's CLOSE lands still delivers the last
// block: the reader ends only once no read is taking data.
test.each(["wasm", "js"])(
  "a close landing during a read loses no data (%s engine)",
  async (engine) => {
    useWasm(engine === "wasm");
    const [a, b] = testPair(enc);
    const st = a.openServiceStream(0, true);
    const msg = text(30); // about 1,000 bytes, one block
    await st.write(msg);
    const peer = await b.acceptStream();
    // Let the block arrive, start a read, and close under it.
    await new Promise((r) => setTimeout(r, 10));
    const reading = peer.read();
    await Promise.resolve();
    peer.receiveClose();
    const got = await reading;
    expect(got).toEqual(msg);
    expect(await peer.read()).toBeNull();
    expect(b.compressionUsed).toBe(0);
    useWasm(true);
  },
);

// A reset landing at any point of a read, between its awaits, leaves
// nothing counted.
test.each(["wasm", "js"])(
  "a reset during a read leaves nothing counted (%s engine)",
  async (engine) => {
    useWasm(engine === "wasm");
    for (let turns = 0; turns < 12; turns++) {
      const [a, b] = testPair(enc);
      const st = a.openServiceStream(0, true);
      await st.write(new Uint8Array(1000).fill(120));
      const peer = await b.acceptStream();
      await new Promise((r) => setTimeout(r, 10));
      const reading = peer.read().catch(() => null);
      for (let i = 0; i < turns; i++) await Promise.resolve();
      peer.reset(1);
      await reading;
      await new Promise((r) => setTimeout(r, 0));
      expect(b.compressionUsed, `reset after ${turns} turns`).toBe(0);
    }
    useWasm(true);
  },
);
