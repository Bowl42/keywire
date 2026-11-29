// A directory that does not answer holds no slot, stream or session past
// its exchange's deadline, and its late answers keep each session's order.
import { afterEach, expect, test, vi } from "vitest";
import { type Cleanup, world } from "../test-relay.ts";
import type { SameNetwork } from "./addr.ts";
import {
  type DiscoveryDirectory,
  type DiscoveryEntry,
  type DiscoveryNode,
  type DiscoveryPut,
  MemoryDiscoveryDirectory,
} from "./directory.ts";
import { DiscoveryStatus } from "./listing.ts";
import { DiscoveryService } from "./service.ts";
import { discoveryFixture, list, request, TEST_LIMITS } from "./test-discovery.ts";

const cleanup: Cleanup = [];
afterEach(() => {
  for (const c of cleanup.splice(0).reverse()) c.close();
  vi.restoreAllMocks();
});

// Gated is a directory in memory whose calls, while it is shut, wait until
// it opens, then apply in the order made.
class Gated implements DiscoveryDirectory {
  readonly memory = new MemoryDiscoveryDirectory();
  #gate: PromiseWithResolvers<void> | undefined;
  started = 0;

  shut(): void {
    this.#gate ??= Promise.withResolvers<void>();
  }

  open(): void {
    this.#gate?.resolve();
    this.#gate = undefined;
  }

  async #pass(): Promise<void> {
    this.started++;
    if (this.#gate) await this.#gate.promise;
  }

  async put(
    session: string,
    entry: DiscoveryEntry | undefined,
    nowMs: number,
  ): Promise<DiscoveryPut> {
    await this.#pass();
    return this.memory.putNow(session, entry, nowMs);
  }
  async drop(session: string): Promise<void> {
    await this.#pass();
    this.memory.dropNow(session);
  }
  async nearby(from: string, rule: SameNetwork): Promise<DiscoveryNode[]> {
    await this.#pass();
    return this.memory.nearbyNow(from, rule);
  }
  async reach(code: string, nowMs: number): Promise<DiscoveryNode | undefined> {
    await this.#pass();
    return this.memory.reachNow(code, nowMs);
  }
}

test("a put the directory does not answer is BUSY at the listing deadline, and the session lists again once it does", async () => {
  const w = await world();
  const directory = new Gated();
  const f = await discoveryFixture(cleanup, { directory });
  const a = await f.node(w.remote, w.nodeCredentials, w.network);
  directory.shut();
  const start = Date.now();
  expect(await list(a, { nearby: true })).toBe(DiscoveryStatus.BUSY);
  expect(Date.now() - start).toBeLessThan(4 * TEST_LIMITS.listingTimeoutMs);
  expect(f.d.calls).toBe(1);
  // While its put has not settled, the session's next listing is BUSY
  // without a call.
  expect(await list(a, { nearby: true, info: Uint8Array.of(1) })).toBe(DiscoveryStatus.BUSY);
  expect(directory.started).toBe(1);
  directory.open();
  await vi.waitFor(() => expect(f.d.calls).toBe(0));
  // The late put applied; the next listing replaces it.
  expect(directory.memory.size).toBe(1);
  expect(await list(a, { nearby: true, info: Uint8Array.of(2) })).toBe(DiscoveryStatus.OK);
  expect((await f.nearby()).map((n) => n.info)).toEqual(["Ag"]);
});

test("a late put is dropped after it when its session ends meanwhile, never left in force", async () => {
  const w = await world();
  const directory = new Gated();
  const f = await discoveryFixture(cleanup, { directory });
  const a = await f.node(w.remote, w.nodeCredentials, w.network);
  directory.shut();
  expect(await list(a, { nearby: true, reach: "ABCD2345", reachTtlMs: 60_000 })).toBe(
    DiscoveryStatus.BUSY,
  );
  a.close();
  await vi.waitFor(() => expect(f.d.sessions()).toEqual([]));
  directory.open();
  await vi.waitFor(() => expect(f.d.calls).toBe(0));
  expect(directory.memory.size).toBe(0);
  expect(directory.memory.reachNow("ABCD2345", Date.now())).toBeUndefined();
});

test("a lookup the directory does not answer is 503 at its deadline, freeing its slot; past the calls in flight, 503 without a call", async () => {
  const directory = new Gated();
  const f = await discoveryFixture(cleanup, {
    directory,
    limits: { writeTimeoutMs: 100, requests: 1, lookupCalls: 2 },
  });
  directory.shut();
  for (const ask of [
    () => f.ask("GET", "/nearby"),
    () => f.ask("POST", "/reach", { body: '{"code":"ABCD2345"}' }),
  ]) {
    const res = await ask();
    expect([res.status, await res.text()]).toEqual([503, "busy\n"]);
    expect(f.d.slots).toBe(0);
  }
  expect(f.d.calls).toBe(2);
  // Two abandoned calls fill the bound: the next is refused, not made.
  const res = await f.ask("GET", "/nearby");
  expect(res.status).toBe(503);
  await res.body?.cancel();
  expect(directory.started).toBe(2);
  directory.open();
  await vi.waitFor(() => expect(f.d.calls).toBe(0));
  expect(await f.nearby()).toEqual([]);
  expect((await f.reach("ABCD2345")).status).toBe(404);
});

test("sessions holding every listing unit leave lookups their own: they are found, one call at a time", async () => {
  const w = await world();
  const directory = new Gated();
  const f = await discoveryFixture(cleanup, {
    directory,
    limits: { listedSessions: 2, lookupCalls: 1 },
  });
  const a = await f.node(w.remote, w.nodeCredentials, w.network);
  const b = await f.node(w.second, w.secondCredentials, w.network);
  expect(await list(a, { nearby: true, reach: "ABCD2345", reachTtlMs: 60_000 })).toBe(
    DiscoveryStatus.OK,
  );
  expect(await list(b, { nearby: true })).toBe(DiscoveryStatus.OK);
  expect([f.d.reserved, f.d.calls]).toEqual([2, 0]);
  // With both sessions still up, holding both units, lookups go on.
  for (let i = 0; i < 3; i++) {
    expect(await f.nearby()).toHaveLength(2);
    expect((await f.reach("ABCD2345")).node?.name).toBe("Synthetic Node");
  }
  // A lookup stalled holds the one lookup unit, whatever the listings
  // hold: the next is refused without a call, until it settles.
  directory.shut();
  const stalled = f.ask("GET", "/nearby");
  await vi.waitFor(() => expect(f.d.calls).toBe(1));
  const refused = await f.ask("GET", "/nearby");
  expect(refused.status).toBe(503);
  await refused.body?.cancel();
  const started = directory.started;
  directory.open();
  expect((await stalled).status).toBe(200);
  await vi.waitFor(() => expect(f.d.calls).toBe(0));
  expect(await f.nearby()).toHaveLength(2);
  expect(directory.started).toBe(started + 1);
});

test("sessions churning while drops stall hold at most listedSessions units, and recover once the directory answers", async () => {
  const w = await world();
  const directory = new Gated();
  const f = await discoveryFixture(cleanup, { directory, limits: { listedSessions: 2 } });
  directory.shut();
  // Two sessions give a listing each, which stalls, and end: each holds
  // its unit until its drop settles.
  for (const [kp, creds] of [
    [w.remote, w.nodeCredentials],
    [w.second, w.secondCredentials],
  ] as const) {
    const n = await f.node(kp, creds, w.network);
    expect(await list(n, { nearby: true })).toBe(DiscoveryStatus.BUSY);
    n.close();
  }
  await vi.waitFor(() => expect(f.d.sessions()).toEqual([]));
  expect(f.d.reserved).toBe(2);
  const started = directory.started;
  // Sessions that come and go giving no listing call nothing and hold
  // nothing; one that gives a listing now is BUSY without a call.
  for (let i = 0; i < 6; i++) {
    const n = await f.node(w.remote, w.nodeCredentials, w.network);
    if (i === 5) expect(await list(n, { nearby: true })).toBe(DiscoveryStatus.BUSY);
    n.close();
    await vi.waitFor(() => expect(f.d.sessions()).toEqual([]));
  }
  expect(directory.started).toBe(started);
  expect(f.d.reserved).toBe(2);
  expect(f.d.calls).toBeLessThanOrEqual(4);
  directory.open();
  await vi.waitFor(() => expect([f.d.calls, f.d.reserved]).toEqual([0, 0]));
  expect(directory.memory.size).toBe(0);
  const n = await f.node(w.remote, w.nodeCredentials, w.network);
  expect(await list(n, { nearby: true })).toBe(DiscoveryStatus.OK);
  expect(await f.nearby()).toHaveLength(1);
});

test("a restored session reserves a unit for the drop of a listing it may hold, if one is free; else it leaves it to the directory", async () => {
  const directory = new Gated();
  const d = new DiscoveryService({ directory, limits: { ...TEST_LIMITS, listedSessions: 1 } });
  const session = (id: string, restored: boolean) =>
    ({
      id,
      network: new Uint8Array(32),
      node: new Uint8Array(16),
      key: new Uint8Array(32),
      name: "Synthetic",
      from: "",
      since: 0,
      restored,
      credentials: () => [],
    }) as const;
  // A fresh session that ends having given nothing drops nothing.
  const fresh = session("a".repeat(32), false);
  d.registered(fresh);
  d.ended(fresh);
  expect([directory.started, d.reserved]).toEqual([0, 0]);
  // A restored one reserves, and its end drops.
  const restored = session("b".repeat(32), true);
  d.registered(restored);
  expect(d.reserved).toBe(1);
  // With no unit free, another restored one reserves none, and its end
  // drops nothing; nor does a saved one its Relay could not go on with.
  const other = session("c".repeat(32), true);
  d.registered(other);
  d.ended(other);
  d.ended(session("d".repeat(32), true));
  expect([directory.started, d.reserved]).toEqual([0, 1]);
  d.ended(restored);
  await vi.waitFor(() => expect([directory.started, d.reserved]).toEqual([1, 0]));
  // A saved one ended with a unit free drops what it may hold.
  d.ended(session("e".repeat(32), true));
  await vi.waitFor(() => expect([directory.started, d.reserved]).toEqual([2, 0]));
});

test("at the default limits, as many listed sessions as lookup calls leave lookups served", async () => {
  const d = new DiscoveryService({ limits: TEST_LIMITS });
  const { listedSessions, lookupCalls } = d.limits;
  expect(listedSessions).toBeGreaterThan(lookupCalls);
  // Restored sessions hold a unit each while they are up.
  for (let i = 0; i < lookupCalls; i++)
    d.registered({
      id: i.toString(16).padStart(32, "0"),
      network: new Uint8Array(32),
      node: new Uint8Array(16),
      key: new Uint8Array(32),
      name: "Synthetic",
      from: "",
      since: 0,
      restored: true,
      credentials: () => [],
    });
  expect(d.reserved).toBe(lookupCalls);
  for (let i = 0; i < 3; i++) {
    const res = await d.fetch(request("GET", "/nearby"), "192.0.2.7");
    expect([res.status, await res.text()]).toEqual([200, "[]"]);
  }
});
