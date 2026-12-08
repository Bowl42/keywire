import { afterEach, expect, it, vi } from "vitest";
import type { Conn, DialOptions } from "../conn.ts";
import { NodePaths } from "./node-paths.ts";

const connection = () => {
  const closed = Promise.withResolvers<Error>();
  return {
    closed: closed.promise,
    rtt: () => 48,
    probe: vi.fn().mockResolvedValue(undefined),
    close: vi.fn(() => closed.resolve(new Error("closed"))),
  } as unknown as Conn;
};
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

it("moves a relayed Node to a peer-to-peer path, waiting longer after each failure until the network changes", async () => {
  vi.useFakeTimers();
  vi.spyOn(Math, "random").mockReturnValue(0.5);
  const relayed = connection();
  const peer = connection();
  const rtc = vi.fn().mockRejectedValue(new Error("no path"));
  const paths = new NodePaths({
    direct: vi.fn().mockRejectedValue(new Error("offline")),
    relay: vi.fn().mockResolvedValue(connection()),
    forwarded: vi.fn(),
    relayed: vi.fn().mockResolvedValue(relayed),
    rtc,
  });
  let live: Conn | undefined;
  const better = vi.fn();
  const link = paths.link({
    target: () => ({
      endpoints: ["ws://node.test"],
      relays: ["wss://relay.test/ws"],
      node: new Uint8Array(16),
    }),
    dialOptions: () => ({ remote: new Uint8Array(32) }) as DialOptions,
    via: () => [],
    live: () => live,
    better,
  });
  const first = link.connect();
  await vi.advanceTimersByTimeAsync(4500);
  expect(await first).toMatchObject({ conn: relayed, path: "relayed" });
  live = relayed;
  link.connected();
  await vi.advanceTimersByTimeAsync(2_000);
  expect(rtc).toHaveBeenCalledOnce();
  expect(rtc.mock.calls[0]![0]).toBe(relayed);
  // Waits of 10, 20 and then 40 s: the third outlasts a round.
  await vi.advanceTimersByTimeAsync(60_000);
  expect(rtc).toHaveBeenCalledTimes(3);
  await vi.advanceTimersByTimeAsync(30_000);
  expect(rtc).toHaveBeenCalledTimes(3);
  // A network change ends the wait.
  rtc.mockResolvedValueOnce(peer);
  link.networkChanged();
  link.upgrade();
  await vi.advanceTimersByTimeAsync(0);
  expect(rtc).toHaveBeenCalledTimes(4);
  expect(better).toHaveBeenCalledOnce();
  expect(await link.connect()).toEqual({ conn: peer, path: "peer-to-peer" });
  link.close();
  paths.close();
});

it("drops a better path found for a connection no longer in use", async () => {
  vi.useFakeTimers();
  vi.spyOn(Math, "random").mockReturnValue(0.5);
  const relayed = connection();
  const peer = connection();
  const paths = new NodePaths({
    direct: vi.fn().mockRejectedValue(new Error("offline")),
    relay: vi.fn().mockResolvedValue(connection()),
    forwarded: vi.fn(),
    relayed: vi.fn().mockResolvedValue(relayed),
    rtc: vi.fn().mockResolvedValue(peer),
  });
  const better = vi.fn();
  const link = paths.link({
    target: () => ({ endpoints: [], relays: ["wss://relay.test/ws"], node: new Uint8Array(16) }),
    dialOptions: () => ({ remote: new Uint8Array(32) }) as DialOptions,
    via: () => [],
    live: () => undefined,
    better,
  });
  const first = link.connect();
  await vi.advanceTimersByTimeAsync(1000);
  await first;
  link.connected();
  await vi.advanceTimersByTimeAsync(2_000);
  expect(peer.close).toHaveBeenCalled();
  expect(better).not.toHaveBeenCalled();
  link.close();
  paths.close();
});

it("offers an indirect path of no better class to be measured, not to take over at once", async () => {
  vi.useFakeTimers();
  vi.spyOn(Math, "random").mockReturnValue(0.5);
  const relayed = connection();
  const faster = { ...connection(), rtt: () => 5 } as unknown as Conn;
  // The first race reaches only relay a; the next round, relay b, faster.
  let round = false;
  const paths = new NodePaths({
    direct: vi.fn().mockRejectedValue(new Error("offline")),
    relay: vi.fn(async (url: string) => {
      if (url.includes("b.test") && !round) throw new Error("offline");
      return connection();
    }),
    forwarded: vi.fn(),
    relayed: vi.fn(async () => (round ? faster : relayed)),
    rtc: vi.fn().mockRejectedValue(new Error("no path")),
  });
  const better = vi.fn();
  const measure = vi.fn(() => true);
  let live: Conn | undefined;
  const link = paths.link({
    target: () => ({
      endpoints: [],
      relays: ["wss://a.test/ws", "wss://b.test/ws"],
      node: new Uint8Array(16),
    }),
    dialOptions: () => ({ remote: new Uint8Array(32) }) as DialOptions,
    via: () => [],
    live: () => live,
    better,
    measure,
  });
  const first = link.connect();
  await vi.advanceTimersByTimeAsync(1000);
  expect(await first).toMatchObject({ conn: relayed, path: "relayed" });
  live = relayed;
  round = true;
  link.connected();
  await vi.advanceTimersByTimeAsync(2_000);
  // Of the same class, though faster: measured, not moved to.
  expect(better).not.toHaveBeenCalled();
  expect(measure).toHaveBeenCalledWith(expect.objectContaining({ conn: faster, path: "relayed" }));
  expect(faster.close).not.toHaveBeenCalled();
  link.close();
  paths.close();
});
