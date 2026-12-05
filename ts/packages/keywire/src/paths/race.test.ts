import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { Conn, DialOptions } from "../conn.ts";
import { TEST_APP } from "../test-app.ts";
import { improvesPath, usableEndpoints } from "./path.ts";
import { raceNode } from "./race.ts";

const options = { remote: new Uint8Array(32), node: new Uint8Array(16) } as DialOptions & {
  node: Uint8Array<ArrayBuffer>;
};
const connection = (rtt = 48) => {
  const closed = Promise.withResolvers<Error>();
  return {
    closed: closed.promise,
    close: vi.fn(() => closed.resolve(new Error("closed"))),
    rtt: () => rtt,
    probe: vi.fn().mockResolvedValue(undefined),
  } as unknown as Conn;
};
const pending = () => new Promise<Conn>(() => {});
beforeEach(() => vi.useFakeTimers());
afterEach(() => vi.useRealTimers());

it("lets direct win without starting forwarding", async () => {
  const conn = connection();
  const dialers = { direct: vi.fn().mockResolvedValue(conn), forwarded: vi.fn() };
  const result = await raceNode(
    ["ws://one.test"],
    () => [connection()],
    options,
    new AbortController().signal,
    dialers,
  );
  expect(result).toEqual({ conn, path: "direct" });
  await vi.advanceTimersByTimeAsync(1500);
  expect(dialers.forwarded).not.toHaveBeenCalled();
});

it("starts forwarding only after 1.5 seconds and cancels a hanging direct attempt", async () => {
  const forwarded = connection();
  const direct = vi.fn((_url, opts: DialOptions) => {
    expect(opts.remote).toBe(options.remote);
    return pending();
  });
  const dialers = {
    direct,
    forwarded: vi.fn().mockResolvedValueOnce(forwarded).mockResolvedValue(connection(60)),
  };
  const carrier = connection();
  const result = raceNode(
    ["ws://one.test"],
    () => [carrier, connection()],
    options,
    new AbortController().signal,
    dialers,
  );
  await vi.advanceTimersByTimeAsync(1499);
  expect(dialers.forwarded).not.toHaveBeenCalled();
  await vi.advanceTimersByTimeAsync(3001);
  // The first forwarding Node answered first: the path names it.
  expect(await result).toEqual({ conn: forwarded, path: "forwarded", carrier });
  expect(dialers.forwarded).toHaveBeenCalledTimes(2);
  expect(direct.mock.calls[0]![1].signal?.aborted).toBe(true);
});

it("forwards by key a device whose Node id it has not, but tries no relay", async () => {
  const target = connection();
  const dialers = {
    direct: vi.fn(),
    forwarded: vi.fn().mockResolvedValue(target),
    relay: vi.fn(),
  };
  const carrier = connection();
  const result = await raceNode(
    [],
    () => [carrier],
    { remote: options.remote, relays: ["wss://relay.test"] } as unknown as DialOptions,
    new AbortController().signal,
    dialers,
  );
  expect(result).toEqual({ conn: target, path: "forwarded", carrier });
  expect(dialers.forwarded).toHaveBeenCalledWith(
    carrier,
    expect.objectContaining({ remote: options.remote }),
  );
  expect(dialers.relay).not.toHaveBeenCalled();
});

it("closes late direct and forwarded losers", async () => {
  let complete: (conn: Conn) => void = () => {};
  const winner = connection();
  const loser = connection();
  const forwardedLoser = connection();
  const dialers = {
    direct: vi.fn(
      () =>
        new Promise<Conn>((resolve) => {
          complete = resolve;
        }),
    ),
    forwarded: vi.fn().mockResolvedValueOnce(winner).mockResolvedValueOnce(forwardedLoser),
  };
  const result = raceNode(
    ["ws://one.test"],
    () => [connection(), connection()],
    options,
    new AbortController().signal,
    dialers,
  );
  await vi.advanceTimersByTimeAsync(4500);
  await result;
  complete(loser);
  await vi.advanceTimersByTimeAsync(0);
  expect(loser.close).toHaveBeenCalledOnce();
  expect(forwardedLoser.close).toHaveBeenCalledOnce();
  expect(winner.close).not.toHaveBeenCalled();
});

it("tries ws and wss endpoints and leaves out others", async () => {
  expect(
    usableEndpoints(["ws://lan.test", "wss://node.test", "https://wrong.test", "broken"]),
  ).toEqual(["ws://lan.test", "wss://node.test"]);
});

it("cancels on removal and bounds a hung race", async () => {
  const controller = new AbortController();
  const direct = vi.fn(pending);
  const dialers = { direct, forwarded: vi.fn(pending) };
  const result = raceNode(["ws://one.test"], () => [], options, controller.signal, dialers);
  const rejected = expect(result).rejects.toThrow("cancelled");
  controller.abort();
  await rejected;
  const timeout = raceNode(
    ["ws://one.test"],
    () => [],
    options,
    new AbortController().signal,
    dialers,
  );
  const timedOut = expect(timeout).rejects.toThrow("timed out");
  await vi.advanceTimersByTimeAsync(20_000);
  await timedOut;
});

it("gives direct paths their head start before trying a relay", async () => {
  const relay = connection();
  const target = connection();
  const direct = vi.fn(pending);
  const dialers = {
    direct,
    relay: vi.fn().mockResolvedValue(relay),
    forwarded: vi.fn(),
    relayed: vi.fn().mockResolvedValue(target),
  };
  const result = raceNode(
    ["wss://one.test"],
    () => [],
    { ...options, relays: ["wss://relay.test"] },
    new AbortController().signal,
    dialers,
  );
  await vi.advanceTimersByTimeAsync(1499);
  expect(dialers.relay).not.toHaveBeenCalled();
  await vi.advanceTimersByTimeAsync(3001);
  expect(await result).toEqual({ conn: target, path: "relayed", relay: "wss://relay.test" });
  expect(dialers.relayed).toHaveBeenCalledWith(
    relay,
    options.node,
    expect.objectContaining({ remote: options.remote }),
  );
});

it("does not dial relays when direct succeeds or the Node id is unknown", async () => {
  const dialers = {
    direct: vi.fn().mockResolvedValue(connection()),
    relay: vi.fn(),
    forwarded: vi.fn(),
  };
  await raceNode(
    ["wss://one.test"],
    () => [],
    { ...options, relays: ["wss://relay.test"] },
    new AbortController().signal,
    dialers,
  );
  await vi.advanceTimersByTimeAsync(1500);
  expect(dialers.relay).not.toHaveBeenCalled();
  const result = raceNode(
    [],
    () => [],
    {
      app: TEST_APP,
      network: options.network,
      keypair: options.keypair,
      remote: options.remote,
      relays: ["wss://relay.test"],
    },
    new AbortController().signal,
    dialers,
  );
  const failed = expect(result).rejects.toThrow("unreachable");
  await vi.advanceTimersByTimeAsync(1500);
  await failed;
  expect(dialers.relay).not.toHaveBeenCalled();
});

it("aborts every direct, forwarded and relay attempt, closing late target connections", async () => {
  const target = Promise.withResolvers<Conn>();
  const controller = new AbortController();
  const dialers = {
    direct: vi.fn((_url: string, _opts: DialOptions) => pending()),
    forwarded: vi.fn((_conn: Conn, _opts: DialOptions) => target.promise),
    relay: vi.fn((_url: string, _opts: Omit<DialOptions, "remote" | "app">) => pending()),
  };
  const forwarder = connection();
  const result = raceNode(
    ["wss://one.test", "wss://two.test"],
    () => [forwarder],
    { ...options, relays: ["wss://relay.test"] },
    controller.signal,
    dialers,
  );
  const failed = expect(result).rejects.toThrow("cancelled");
  await vi.advanceTimersByTimeAsync(1500);
  controller.abort();
  await failed;
  expect(dialers.direct.mock.calls.every(([, opts]) => opts.signal!.aborted)).toBe(true);
  expect(dialers.forwarded.mock.calls[0]![1].signal!.aborted).toBe(true);
  expect(dialers.relay.mock.calls[0]![1].signal!.aborted).toBe(true);
  const late = connection();
  target.resolve(late);
  await vi.advanceTimersByTimeAsync(0);
  expect(late.close).toHaveBeenCalledOnce();
  expect(forwarder.close).not.toHaveBeenCalled();
  expect(vi.getTimerCount()).toBe(0);
});

it("selects the lower end-to-end RTT across forwarded and relayed paths", async () => {
  const slow = connection(100);
  const fast = connection(30);
  const result = raceNode(
    [],
    () => [connection()],
    { ...options, relays: ["wss://relay.test"] },
    new AbortController().signal,
    {
      direct: vi.fn(),
      relay: vi.fn().mockResolvedValue(connection()),
      forwarded: vi.fn().mockResolvedValue(slow),
      relayed: vi.fn().mockResolvedValue(fast),
    },
  );
  await vi.advanceTimersByTimeAsync(1500);
  expect(await result).toEqual({ conn: fast, path: "relayed", relay: "wss://relay.test" });
  expect(slow.close).toHaveBeenCalledOnce();
  expect(fast.probe).toHaveBeenCalledWith(3000);
});

it("lets direct displace an indirect candidate while RTTs are being collected", async () => {
  const pendingDirect = Promise.withResolvers<Conn>();
  const indirect = connection(3);
  const direct = connection(200);
  const result = raceNode(
    ["wss://node.test"],
    () => [connection()],
    options,
    new AbortController().signal,
    {
      direct: vi.fn().mockReturnValue(pendingDirect.promise),
      forwarded: vi.fn().mockResolvedValue(indirect),
    },
  );
  await vi.advanceTimersByTimeAsync(1500);
  expect(indirect.close).not.toHaveBeenCalled();
  pendingDirect.resolve(direct);
  expect(await result).toEqual({ conn: direct, path: "direct" });
  expect(indirect.close).toHaveBeenCalledOnce();
});

it("requires both hysteresis thresholds and always prefers direct", () => {
  const path = (rtt: number, path: "direct" | "relayed" | "forwarded" = "relayed") => ({
    conn: connection(rtt),
    path,
  });
  expect(improvesPath(path(100), path(80))).toBe(false);
  expect(improvesPath(path(100), path(70))).toBe(false);
  expect(improvesPath(path(50), path(30))).toBe(false);
  expect(improvesPath(path(100), path(48, "forwarded"))).toBe(true);
  expect(improvesPath(path(3), path(200, "direct"))).toBe(true);
  expect(improvesPath(path(200, "direct"), path(3))).toBe(false);
  expect(improvesPath(path(0), path(48))).toBe(false);
  expect(improvesPath(path(100), path(0))).toBe(false);
});

it("does not select an indirect connection that closes while other paths are still racing", async () => {
  const indirect = connection(48);
  const result = raceNode(
    ["wss://node.test"],
    () => [connection()],
    options,
    new AbortController().signal,
    { direct: vi.fn(pending), forwarded: vi.fn().mockResolvedValue(indirect) },
  );
  const failed = expect(result).rejects.toThrow("unreachable");
  await vi.advanceTimersByTimeAsync(1500);
  indirect.close();
  await vi.advanceTimersByTimeAsync(3000);
  await failed;
  expect(vi.getTimerCount()).toBe(0);
});

it("tries a relay at once when no direct path is left to answer", async () => {
  for (const [endpoints, direct] of [
    [[], vi.fn()],
    [["wss://one.test"], vi.fn().mockRejectedValue(new Error("refused"))],
  ] as const) {
    const target = connection();
    const dialers = {
      direct,
      relay: vi.fn().mockResolvedValue(connection()),
      forwarded: vi.fn(),
      relayed: vi.fn().mockResolvedValue(target),
    };
    const result = raceNode(
      [...endpoints],
      () => [],
      { ...options, relays: ["wss://relay.test"] },
      new AbortController().signal,
      dialers,
    );
    await vi.advanceTimersByTimeAsync(0);
    expect(dialers.relay).toHaveBeenCalledOnce();
    expect(await result).toEqual({ conn: target, path: "relayed", relay: "wss://relay.test" });
  }
});

it("limits many relay attempts to four and cancels the queued URLs", async () => {
  const abort = new AbortController();
  const relay = vi.fn(() => pending());
  const result = raceNode(
    [],
    () => [],
    {
      ...options,
      relays: Array.from({ length: 12 }, (_, i) => `wss://relay-${i}.test/`),
    },
    abort.signal,
    { direct: vi.fn(), forwarded: vi.fn(), relay },
  );
  const rejected = expect(result).rejects.toThrow("cancelled");
  await vi.advanceTimersByTimeAsync(0);
  expect(relay).toHaveBeenCalledTimes(4);
  abort.abort();
  await rejected;
  await vi.advanceTimersByTimeAsync(20_000);
  expect(relay).toHaveBeenCalledTimes(4);
});
