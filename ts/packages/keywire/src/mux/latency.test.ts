import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { encodeFrame, FrameType, parseFrame } from "./frame.ts";
import { Session } from "./session.ts";

let session: Session;
let records: Uint8Array<ArrayBuffer>[];
let close: ReturnType<typeof vi.fn<() => void>>;
beforeEach(() => {
  vi.useFakeTimers();
  records = [];
  close = vi.fn();
  session = new Session(
    { write: (record) => records.push(record.slice()), close },
    {
      dialer: true,
      maxStreams: 8,
      acceptBacklog: 4,
      keepAliveMs: 15_000,
      timeoutMs: 45_000,
      stallTimeoutMs: 30_000,
    },
  );
});
afterEach(() => {
  session.close();
  vi.useRealTimers();
});
const pong = (data = parseFrame(records.at(-1)!, 0)[0].data!) =>
  session.receive(encodeFrame({ type: FrameType.Pong, stream: 0, data }));

it("pings on start, ignores mismatches and duplicates, and smooths matching RTT samples", async () => {
  expect(session.rtt()).toBe(0);
  await vi.advanceTimersByTimeAsync(0);
  expect(records).toHaveLength(1);
  expect(parseFrame(records[0]!, 0)[0].type).toBe(FrameType.Ping);
  const initial = parseFrame(records[0]!, 0)[0].data!;
  const mismatch = initial.slice();
  mismatch[0] = mismatch[0]! ^ 255;
  await vi.advanceTimersByTimeAsync(40);
  pong(mismatch);
  expect(session.rtt()).toBe(0);
  await vi.advanceTimersByTimeAsync(8);
  pong(initial);
  expect(session.rtt()).toBe(48);
  await vi.advanceTimersByTimeAsync(100);
  pong(initial);
  expect(session.rtt()).toBe(48);
  await vi.advanceTimersByTimeAsync(15_000 - 148);
  expect(records).toHaveLength(2);
  await vi.advanceTimersByTimeAsync(80);
  pong();
  expect(session.rtt()).toBe(52);
});

it("shares one outstanding ping and resolves concurrent probes on its pong", async () => {
  const one = session.probe(3000);
  const two = session.probe(3000);
  expect(two).toBe(one);
  await vi.advanceTimersByTimeAsync(48);
  expect(records).toHaveLength(1);
  pong();
  await expect(one).resolves.toBeUndefined();
  expect(session.rtt()).toBe(48);
  const next = session.probe(3000);
  expect(records).toHaveLength(2);
  await vi.advanceTimersByTimeAsync(16);
  pong();
  await next;
  await vi.advanceTimersByTimeAsync(3000);
  expect(close).not.toHaveBeenCalled();
});

it("keeps the earliest probe deadline and fails the session despite other peer traffic", async () => {
  const one = session.probe(10_000);
  const failed = expect(one).rejects.toThrow("peer timed out");
  await vi.advanceTimersByTimeAsync(100);
  expect(session.probe(3000)).toBe(one);
  expect(session.probe(20_000)).toBe(one);
  await vi.advanceTimersByTimeAsync(2999);
  pong(new Uint8Array(8));
  expect(close).not.toHaveBeenCalled();
  await vi.advanceTimersByTimeAsync(1);
  await failed;
  expect(await session.closed).toBe(session.err);
  expect(close).toHaveBeenCalledOnce();
  expect(vi.getTimerCount()).toBe(0);
  await expect(session.probe(3000)).rejects.toThrow("peer timed out");
});

it("leaves a session carrying a kept stream to its idle timeout when a probe times out", async () => {
  // A stream of the transport's own keeps nothing; a kept one does.
  session.openServiceStream(1);
  const kept = session.openServiceStream(0);
  kept.keep();
  const missed = expect(session.probe(3000)).rejects.toThrow("peer timed out");
  await vi.advanceTimersByTimeAsync(3000);
  await missed;
  expect(session.err).toBeUndefined();
  expect(close).not.toHaveBeenCalled();
  kept.reset(0);
  const failed = expect(session.probe(3000)).rejects.toThrow("peer timed out");
  await vi.advanceTimersByTimeAsync(3000);
  await failed;
  expect(close).toHaveBeenCalledOnce();
});

it("rejects pending probes and clears their timer on local close", async () => {
  const result = session.probe(3000);
  const failed = expect(result).rejects.toThrow("closed locally");
  session.close();
  await failed;
  await vi.advanceTimersByTimeAsync(0);
  expect(records).toHaveLength(1);
  expect(vi.getTimerCount()).toBe(0);
});

it("measures on demand, leaving a recent ping to answer and replacing a stale one", async () => {
  await vi.advanceTimersByTimeAsync(0);
  expect(records).toHaveLength(1);
  session.measure(1000);
  expect(records).toHaveLength(1);
  await vi.advanceTimersByTimeAsync(30);
  pong();
  expect(session.rttSample()).toEqual({ sample: 30, count: 1 });
  session.measure(1000);
  expect(records).toHaveLength(2);
  const unanswered = parseFrame(records[1]!, 0)[0].data!;
  await vi.advanceTimersByTimeAsync(2000);
  session.measure(1000);
  expect(records).toHaveLength(3);
  // The stale ping's pong no longer counts; the new one's does.
  pong(unanswered);
  await vi.advanceTimersByTimeAsync(50);
  pong();
  expect(session.rttSample()).toEqual({ sample: 50, count: 2 });
  expect(session.err).toBeUndefined();
});
