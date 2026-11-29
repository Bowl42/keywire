import { afterEach, expect, test, vi } from "vitest";
import { ResetError } from "./errors.ts";
import { CODE_REFUSED, encodeFrame, FrameType } from "./frame.ts";
import type { Session } from "./session.ts";
import type { Stream } from "./stream.ts";
import { testPair } from "./test-pair.ts";

const opened: Session[] = [];
afterEach(() => {
  for (const s of opened.splice(0)) s.close();
  vi.useRealTimers();
});

function pair(): [Session, Session] {
  const both = testPair({ serviceTimeoutMs: 100 });
  opened.push(...both);
  return both;
}

test.each([1, 2, 3, 4, 9, 15, 16, 255])("service %i resets only its stream", async (service) => {
  const [a, b] = pair();
  const rejected = a.openServiceStream(service);
  await expect(rejected.read()).rejects.toMatchObject({ code: CODE_REFUSED, remote: true });
  const st = a.openServiceStream(0);
  // A service byte alone must make the stream available.
  const peer = await b.acceptStream();
  await st.write(Uint8Array.of(42));
  expect(await peer.read()).toEqual(Uint8Array.of(42));
});

test("a silent service times out while application streams can still be accepted", async () => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  const [a, b] = pair();
  const silent = a.openStream();
  const reset = expect(silent.read()).rejects.toBeInstanceOf(ResetError);
  const st = a.openServiceStream(0);
  const peer = await b.acceptStream();
  expect(peer.id).toBe(st.id);
  await vi.advanceTimersByTimeAsync(100);
  await reset;
  await st.write(Uint8Array.of(7));
  expect(await peer.read()).toEqual(Uint8Array.of(7));
});

test("services are a byte: 0 and 256 cannot be registered", () => {
  const [, b] = pair();
  for (const service of [0, 256, 1.5]) expect(() => b.registerService(service, () => {})).toThrow();
});

test.each([1, 2, 4, 7, 16, 255])(
  "registered service %i gets its stream without the byte",
  async (service) => {
    const [a, b] = pair();
    const incoming = Promise.withResolvers<Stream>();
    b.registerService(service, incoming.resolve);
    const st = a.openServiceStream(service);
    const peer = await incoming.promise;
    await st.write(Uint8Array.of(17));
    expect(await peer.read()).toEqual(Uint8Array.of(17));
  },
);

test("pending service bytes and application streams share the accept backlog", async () => {
  // The classification timers must not fire before the bytes are given,
  // however slow the runner: they wait for a clock the test never moves.
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  const [a, b] = pair();
  const streams = Array.from({ length: 5 }, () => a.openStream());
  await expect(streams[4]!.read()).rejects.toMatchObject({ code: CODE_REFUSED });
  const rejected = streams
    .slice(0, 4)
    .map((st) => expect(st.read()).rejects.toBeInstanceOf(ResetError));
  // Supply the bytes directly, before their timers expire: all four slots
  // move from pending classification into the application accept queue.
  for (const st of streams.slice(0, 4))
    b.receive(encodeFrame({ type: FrameType.Data, stream: st.id, data: Uint8Array.of(0) }));
  const extra = a.openServiceStream(0);
  await expect(extra.read()).rejects.toMatchObject({ code: CODE_REFUSED });
  for (let i = 0; i < 4; i++) (await b.acceptStream()).reset(CODE_REFUSED);
  await Promise.all(rejected);
});

test("pending services respect the stream limit", async () => {
  const both = testPair({ serviceTimeoutMs: 100, maxStreams: 2 });
  opened.push(...both);
  const [a, b] = both;
  // One peer stream plus one local stream occupy the receiver's two slots.
  b.openStream();
  const first = a.openStream();
  const second = a.openStream();
  const resetFirst = expect(first.read()).rejects.toBeInstanceOf(ResetError);
  await expect(second.read()).rejects.toMatchObject({ code: CODE_REFUSED });
  await resetFirst;
});

test("a flood of unknown services cannot grow the reset queue", () => {
  const [, b] = pair();
  const frames: Uint8Array[] = [];
  for (let i = 0; i < 9; i++) {
    const id = 2 * i + 1;
    frames.push(encodeFrame({ type: FrameType.Open, stream: id }));
    frames.push(encodeFrame({ type: FrameType.Data, stream: id, data: Uint8Array.of(9) }));
  }
  const record = new Uint8Array(frames.reduce((n, f) => n + f.length, 0));
  let offset = 0;
  for (const f of frames) {
    record.set(f, offset);
    offset += f.length;
  }
  b.receive(record);
  expect(b.err?.message).toMatch(/too many refused streams/);
});
