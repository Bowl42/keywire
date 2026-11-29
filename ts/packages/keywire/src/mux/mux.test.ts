import { afterEach, describe, expect, test, vi } from "vitest";
import type { Bytes } from "../noise/crypto.ts";
import {
  GoingAway,
  ProtocolError,
  ResetError,
  SessionClosed,
  SessionDrained,
  StreamClosed,
  WriteQueueFull,
} from "./errors.ts";
import {
  CODE_REFUSED,
  CONN_WINDOW,
  DATA_HEADER,
  encodeFrame,
  type Frame,
  FrameType,
  grantBatch,
  MAX_CONN_WINDOW,
  MAX_RECORD,
  MAX_STREAM_WINDOW,
  parseFrame,
  STREAM_WINDOW,
} from "./frame.ts";
import { nextTask } from "./nexttask.ts";
import { type Records, Session, type SessionConfig } from "./session.ts";
import type { Stream } from "./stream.ts";

const config: SessionConfig = {
  dialer: false,
  maxStreams: 8,
  acceptBacklog: 4,
  keepAliveMs: 3_600_000,
  timeoutMs: 3_600_000,
  stallTimeoutMs: 3_600_000,
};

// link delivers records asynchronously, in order, like a real connection.
class Link implements Records {
  peer: Session | undefined;
  closed = false;
  onClose: () => void = () => {};
  records = 0;
  write(record: Bytes): void {
    this.records++;
    const copy = record.slice();
    queueMicrotask(() => this.peer?.receive(copy));
  }
  close(): void {
    this.closed = true;
    // Records written before the close still arrive, as over a socket.
    queueMicrotask(() => this.onClose());
  }
}

const open_: Session[] = [];
afterEach(() => {
  for (const s of open_.splice(0)) s.close();
});

function sessions(
  a: Partial<SessionConfig> = {},
  b: Partial<SessionConfig> = {},
): [Session, Session] {
  const la = new Link();
  const lb = new Link();
  const sa = new Session(la, { ...config, ...a, dialer: true });
  const sb = new Session(lb, { ...config, ...b });
  la.peer = sb;
  lb.peer = sa;
  la.onClose = () => sb.fail(new SessionClosed("peer closed"));
  lb.onClose = () => sa.fail(new SessionClosed("peer closed"));
  open_.push(sa, sb);
  return [sa, sb];
}

async function readAll(st: Stream): Promise<Bytes> {
  const parts: Bytes[] = [];
  for (let c = await st.read(); c; c = await st.read()) parts.push(c);
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

const tick = () => new Promise((r) => setTimeout(r, 20));

test("echo larger than the window", async () => {
  const [a, b] = sessions();
  const payload = crypto.getRandomValues(new Uint8Array(60_000));
  const big = new Uint8Array(5 * STREAM_WINDOW + 123);
  for (let i = 0; i < big.length; i += payload.length)
    big.set(payload.subarray(0, big.length - i), i);

  void (async () => {
    const st = await b.acceptStream();
    for (let c = await st.read(); c; c = await st.read()) await st.write(c);
    await st.closeWrite();
  })();

  const st = a.openStream();
  void st.write(big).then(() => st.closeWrite());
  expect(await readAll(st)).toEqual(big);
});

test("writer waits at the window", async () => {
  const [a, b] = sessions();
  const st = a.openStream();
  let done = false;
  const w = st.write(new Uint8Array(STREAM_WINDOW + 1)).then(() => (done = true));
  await tick();
  expect(done).toBe(false);
  const peer = await b.acceptStream();
  let got = 0;
  while (got < STREAM_WINDOW + 1) got += (await peer.read())!.length;
  await w;
  expect(done).toBe(true);
});

// A receiver with wider windows grants the rest with the first credit it
// returns, and then takes that much without reading, and no more.
test("wider windows", async () => {
  const streamWindow = 4 * STREAM_WINDOW;
  const [a, b] = sessions({}, { streamWindow, connWindow: 2 * CONN_WINDOW });
  const st = a.openStream();
  // Consuming one batch of the initial connection window widens both.
  const first = grantBatch(CONN_WINDOW);
  await st.write(new Uint8Array(first));
  const peer = await b.acceptStream();
  for (let got = 0; got < first; ) got += (await peer.read())!.length;
  // Unreturned credit stays below one batch of the wider window, so this
  // much fits, and a batch more does not.
  await st.write(new Uint8Array(streamWindow - grantBatch(streamWindow)));
  let done = false;
  const w = st.write(new Uint8Array(grantBatch(streamWindow) + 1)).then(() => (done = true));
  await tick();
  expect(done).toBe(false);
  for (let got = 0; got < streamWindow + 1; ) got += (await peer.read())!.length;
  await w;
});

test("data beyond a wider window", async () => {
  const s = new Session(new Link(), { ...config, streamWindow: 2 * STREAM_WINDOW });
  open_.push(s);
  for (const f of [open(1), ...fill(1, STREAM_WINDOW + 1)]) s.receive(encodeFrame(f));
  expect(await s.closed).toBeInstanceOf(ProtocolError);
});

test("windows out of range", () => {
  for (const w of [
    { streamWindow: STREAM_WINDOW - 1 },
    { streamWindow: MAX_STREAM_WINDOW + 1 },
    { connWindow: CONN_WINDOW - 1 },
    { connWindow: MAX_CONN_WINDOW + 1 },
    { streamWindow: 1.5 * STREAM_WINDOW + 0.5 },
  ])
    expect(() => new Session(new Link(), { ...config, ...w })).toThrow(RangeError);
});

// Writes that do not wait for each other queue up to the limit; one more
// resets the stream, so what the peer gets has no gap in it, and fails
// every write still waiting.
test("writes beyond the write queue reset the stream", async () => {
  const [a, b] = sessions({ writeQueue: 10_000 });
  const st = a.openStream();
  // The windows take the first megabyte; the queue holds what follows.
  await st.write(new Uint8Array(STREAM_WINDOW));
  const peer = await b.acceptStream();
  const writes: Promise<void>[] = [];
  for (let i = 0; i < 1000; i++) writes.push(st.write(new Uint8Array(100)));
  const results = await Promise.allSettled(writes);
  const reasons = results.map((r) => (r.status === "rejected" ? r.reason : undefined));
  // 100 bytes and 64 more each: 60 fit in 10 000. The reset fails those
  // too, as none of them went out.
  expect(reasons.findIndex((r) => r instanceof WriteQueueFull)).toBe(60);
  expect(reasons.filter((r) => r instanceof WriteQueueFull)).toHaveLength(1);
  expect(reasons.every((r) => r instanceof WriteQueueFull || r instanceof ResetError)).toBe(true);
  await expect(readAll(peer)).rejects.toBeInstanceOf(ResetError);
});

// A writer that awaits each write never meets the limit, however large
// each write.
test("one write waits alone whatever its size", async () => {
  const [a, b] = sessions({ writeQueue: 1 });
  const st = a.openStream();
  const big = new Uint8Array(3 * STREAM_WINDOW).map((_, i) => i);
  const reader = b.acceptStream().then(readAll);
  await st.write(big);
  await st.write(big);
  await st.closeWrite();
  const got = await reader;
  expect(got.length).toBe(2 * big.length);
});

test("close queues once behind waiting writes", async () => {
  const [a, b] = sessions();
  const st = a.openStream();
  void st.write(new Uint8Array(STREAM_WINDOW + 1));
  const closes = [st.closeWrite(), st.closeWrite(), st.closeWrite()];
  expect(closes[1]).toBe(closes[0]);
  const reader = b.acceptStream().then(readAll);
  await Promise.all(closes);
  expect((await reader).length).toBe(STREAM_WINDOW + 1);
});

test("write queue out of range", () => {
  for (const writeQueue of [0, -1, 1.5])
    expect(() => new Session(new Link(), { ...config, writeQueue })).toThrow(RangeError);
});

// A stream reset before its open went out is never named to the peer,
// which would take a reset for a stream it never saw as a violation.
test("reset before the open goes out sends nothing", async () => {
  const [a, b] = sessions();
  const st = a.openStream();
  void st.write(Uint8Array.of(1));
  st.reset(0);
  const next = a.openStream();
  await next.write(Uint8Array.of(2));
  await next.closeWrite();
  const peer = await b.acceptStream();
  expect(await readAll(peer)).toEqual(Uint8Array.of(2));
  expect(b.err).toBeUndefined();
});

test("stream limit", () => {
  const [a] = sessions({}, { acceptBacklog: config.maxStreams });
  for (let i = 0; i < config.maxStreams; i++) a.openStream();
  expect(() => a.openStream()).toThrow(/too many/);
});

test("backlog refuses", async () => {
  const [a] = sessions();
  let last: Stream | undefined;
  for (let i = 0; i <= config.acceptBacklog; i++) last = a.openStream();
  await expect(last!.read()).rejects.toSatisfy(
    (e) => e instanceof ResetError && e.code === CODE_REFUSED,
  );
});

test("reset reaches the peer", async () => {
  const [a, b] = sessions();
  const st = a.openStream();
  const peer = await b.acceptStream();
  st.reset(42);
  await expect(peer.read()).rejects.toSatisfy(
    (e) => e instanceof ResetError && e.code === 42 && e.remote,
  );
  await expect(st.write(Uint8Array.of(1))).rejects.toThrow();
});

test("closing the session unblocks streams", async () => {
  const [a, b] = sessions();
  const st = a.openStream();
  await b.acceptStream();
  const r = st.read();
  b.close();
  await expect(r).rejects.toBeInstanceOf(SessionClosed);
});

test("keepalive detects a silent peer", async () => {
  const s = new Session(new Link(), { ...config, keepAliveMs: 10, timeoutMs: 50 });
  open_.push(s);
  expect((await s.closed).message).toMatch(/timed out/);
});

test("keepalive is answered", async () => {
  // The keepalive clock is faked and moved a tick at a time, each tick
  // followed by the flushes that carry the ping's answer: a loaded
  // runner's late timers cannot pass for a silent peer. The wait spans
  // three timeouts.
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "Date"] });
  try {
    const [a] = sessions({ keepAliveMs: 10, timeoutMs: 200 }, { keepAliveMs: 10, timeoutMs: 200 });
    for (let elapsed = 0; elapsed < 600; elapsed += 10) {
      await vi.advanceTimersByTimeAsync(10);
      for (let i = 0; i < 3; i++) await new Promise<void>((r) => nextTask(r));
    }
    expect(a.err).toBeUndefined();
  } finally {
    vi.useRealTimers();
  }
});

const open = (stream: number): Frame => ({ type: FrameType.Open, stream });
const data = (stream: number, n: number): Frame => ({
  type: FrameType.Data,
  stream,
  data: new Uint8Array(n),
});

// fill sends n bytes on a stream in maximal records.
function writeStreams(s: Session, n: number): Promise<void>[] {
  return Array.from({ length: n }, () => s.openStream().write(new Uint8Array(STREAM_WINDOW)));
}

test("a peer that stops reading is closed", async () => {
  const [a] = sessions({ stallTimeoutMs: 50 }, { acceptBacklog: 8 });
  const writes = writeStreams(a, CONN_WINDOW / STREAM_WINDOW + 1);
  expect((await a.closed).message).toMatch(/stopped reading/);
  await Promise.allSettled(writes);
});

test("a slow reader is not stalled", async () => {
  const streams = CONN_WINDOW / STREAM_WINDOW + 2;
  // Far longer than a read takes even on a loaded machine.
  const [a, b] = sessions({ stallTimeoutMs: 1000 }, { acceptBacklog: streams });
  const writes = writeStreams(a, streams);
  for (let i = 0; i < streams; i++) {
    const st = await b.acceptStream();
    void (async () => {
      // Each read drains one queued chunk; pace them.
      while (await st.read()) await new Promise((r) => setTimeout(r, 10));
    })().catch(() => {});
  }
  await Promise.all(writes);
  expect(a.err).toBeUndefined();
});

function fill(stream: number, n: number): Frame[] {
  const out: Frame[] = [];
  for (; n > 0; n -= Math.min(n, MAX_RECORD - DATA_HEADER))
    out.push(data(stream, Math.min(n, MAX_RECORD - DATA_HEADER)));
  return out;
}

describe("protocol violations", () => {
  const connFlood: Frame[] = [];
  for (let id = 1; id <= 9; id += 2) connFlood.push(open(id), ...fill(id, STREAM_WINDOW));
  const cases: [string, Frame[]][] = [
    ["data beyond stream window", [open(1), ...fill(1, STREAM_WINDOW + 1)]],
    ["data beyond connection window", connFlood],
    [
      "stream window beyond maximum",
      [open(1), { type: FrameType.Window, stream: 1, n: MAX_STREAM_WINDOW - STREAM_WINDOW + 1 }],
    ],
    [
      "connection window beyond maximum",
      [{ type: FrameType.Window, stream: 0, n: MAX_CONN_WINDOW - CONN_WINDOW + 1 }],
    ],
    ["open with our parity", [open(2)]],
    ["reused stream id", [open(3), open(1)]],
    ["frame for unopened stream", [data(5, 1)]],
    ["data after close", [open(1), { type: FrameType.Close, stream: 1 }, data(1, 1)]],
    ["open after goaway", [open(1), { type: FrameType.GoAway, stream: 0 }, open(3)]],
    [
      "duplicate goaway",
      [open(1), { type: FrameType.GoAway, stream: 0 }, { type: FrameType.GoAway, stream: 0 }],
    ],
  ];
  for (const [name, frames] of cases) {
    test(name, async () => {
      const s = new Session(new Link(), { ...config, acceptBacklog: 8 });
      open_.push(s);
      for (const f of frames) s.receive(encodeFrame(f));
      expect(await s.closed).toBeInstanceOf(ProtocolError);
    });
  }
});

test("parseFrame rejects malformed input", () => {
  const bad = [
    [],
    [FrameType.Data],
    [FrameType.Ping, 0, 1, 2],
    [FrameType.Ping, 1, 0, 0, 0, 0, 0, 0, 0, 0],
    [FrameType.Data, 0, 1, 1],
    [FrameType.Data, 1, 5, 1],
    [FrameType.Open, 0],
    [FrameType.Reset, 0, 1],
    [FrameType.Window, 1],
    [99, 1],
    [FrameType.Data, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01],
  ].map((b) => Uint8Array.from(b));
  for (const b of bad) expect(() => parseFrame(b, 0), `${b}`).toThrow(/malformed/);
});

test("small writes share records", async () => {
  const la = new Link();
  const lb = new Link();
  const a = new Session(la, { ...config, dialer: true });
  const b = new Session(lb, config);
  la.peer = b;
  lb.peer = a;
  open_.push(a, b);
  const st = a.openStream();
  const writes = 1000;
  for (let i = 0; i < writes; i++) void st.write(new TextEncoder().encode("0123456789"));
  await st.closeWrite();
  const peer = await b.acceptStream();
  expect((await readAll(peer)).length).toBe(writes * 10);
  expect(la.records).toBeLessThan(writes / 10);
});

test("reset returns connection credit", async () => {
  const [a, b] = sessions({}, { acceptBacklog: 8 });
  const stuck: Stream[] = [];
  for (let i = 0; i < CONN_WINDOW / STREAM_WINDOW; i++) {
    const st = a.openStream();
    await st.write(new Uint8Array(STREAM_WINDOW));
    stuck.push(st);
  }
  await tick();
  for (const st of stuck) st.reset(0);
  void (async () => {
    for (;;) {
      const p = await b.acceptStream();
      void readAll(p).catch(() => {});
    }
  })().catch(() => {});
  const st = a.openStream();
  await expect(
    Promise.race([
      st.write(new Uint8Array(STREAM_WINDOW)),
      new Promise((_, r) => setTimeout(() => r(new Error("credit leaked")), 2000)),
    ]),
  ).resolves.toBeUndefined();
});

test("reset takes only codes a varint carries", () => {
  const [a] = sessions();
  const st = a.openStream();
  for (const bad of [-1, 1.5, 2 ** 53, Number.NaN])
    expect(() => st.reset(bad), String(bad)).toThrow(RangeError);
  st.reset(Number.MAX_SAFE_INTEGER);
});

describe("close", () => {
  test("delivers what was written while the peer still sends", async () => {
    const [a, b] = sessions();
    const st = a.openStream();
    const want = new Uint8Array(3 * STREAM_WINDOW).fill(7);
    const writing = st.write(want).then(() => st.close());
    const peer = await b.acceptStream();
    let got = 0;
    for (let c = await peer.read(); c; c = await peer.read()) got += c.length;
    await writing;
    expect(got).toBe(want.length);
    await expect(st.read()).rejects.toBeInstanceOf(StreamClosed);
  });

  test("drops what comes after it, returning the credit", async () => {
    const [a, b] = sessions();
    const st = a.openStream();
    await st.write(Uint8Array.of(1));
    const peer = await b.acceptStream();
    await peer.read();
    await st.close();
    // Far past one window: the dropped data's credit came back.
    await peer.write(new Uint8Array(4 * STREAM_WINDOW));
    expect(await peer.read()).toBeNull();
    await peer.close();
  });
});

describe("goaway", () => {
  test("drains: open streams carry on, then both sides end", async () => {
    let told = 0;
    const [a, b] = sessions({}, { onGoAway: () => told++ });
    const st = a.openStream();
    await st.write(Uint8Array.of(1));
    const peer = await b.acceptStream();
    await peer.read();
    a.goAway();
    expect(() => a.openStream()).toThrow(GoingAway);
    await tick();
    expect(told).toBe(1);
    expect(() => b.openStream()).toThrow(GoingAway);
    await st.write(Uint8Array.of(2));
    await peer.write(Uint8Array.of(3));
    await st.closeWrite();
    expect(Array.from(await readAll(peer))).toEqual([2]);
    await peer.close();
    expect(Array.from(await readAll(st))).toEqual([3]);
    expect(await a.closed).toBeInstanceOf(SessionDrained);
    expect(await b.closed).toBeInstanceOf(SessionDrained);
  });

  test("follows the opens before it", async () => {
    const [a, b] = sessions();
    const st = a.openStream();
    a.goAway();
    await st.write(Uint8Array.of(1));
    const peer = await b.acceptStream();
    expect(Array.from((await peer.read())!)).toEqual([1]);
    await st.close();
    await peer.close();
    expect(await a.closed).toBeInstanceOf(SessionDrained);
    expect(await b.closed).toBeInstanceOf(SessionDrained);
  });

  test("ends an idle session at once", async () => {
    const [a, b] = sessions();
    b.goAway();
    expect(await a.closed).toBeInstanceOf(SessionDrained);
    expect(await b.closed).toBeInstanceOf(SessionDrained);
  });
});
