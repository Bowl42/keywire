import { afterEach, expect, test, vi } from "vitest";
import { Client, type ClientOptions } from "./client.ts";
import { type Conn, type DialOptions, registerService, serveExtension } from "./conn.ts";
import { isKeywireError, KeywireError } from "./errors.ts";
import { GoingAway } from "./mux/errors.ts";
import { CODE_CANCEL } from "./mux/frame.ts";
import type { Stream } from "./mux/stream.ts";
import type { Dialers } from "./paths/race.ts";
import type { Roster } from "./roster/state.ts";

// Fake connections have no session to register services on or open
// streams of.
vi.mock("./conn.ts", async (original) => ({
  ...(await original<typeof import("./conn.ts")>()),
  registerService: vi.fn(),
  serveExtension: vi.fn(),
  openServiceStream: vi.fn(() => {
    throw new Error("no session");
  }),
}));

const keyA = new Uint8Array(32).fill(1);
const keyB = new Uint8Array(32).fill(2);
const member = new Uint8Array(32).fill(3);
const self = new Uint8Array(32).fill(9);

interface FakeConn extends Conn {
  push(stream: Stream): void;
  peerGoesAway(): void;
  // goesSilent has the fake's peer fall silent past idleTimeoutMs while it
  // carries a kept stream.
  goesSilent(): void;
}

// rtt gives each round-trip sample the fake's session takes, one each time
// it is asked: 10 ms by default.
function fakeConn(peer: Uint8Array, rtt: () => number = () => 10): FakeConn {
  let samples = 0;
  const closed = Promise.withResolvers<Error>();
  const away = Promise.withResolvers<void>();
  const takers: ((st: Stream) => void)[] = [];
  let going = false;
  let silent = false;
  const overdue: (() => void)[] = [];
  const conn = {
    peer,
    closed: closed.promise,
    wentAway: away.promise,
    get goingAway() {
      return going;
    },
    get overdue() {
      return silent;
    },
    onOverdue: (f: () => void) => overdue.push(f),
    goesSilent: () => {
      silent = true;
      for (const f of overdue) f();
    },
    goAway: vi.fn(() => {
      going = true;
      away.resolve();
    }),
    close: vi.fn(() => closed.resolve(new Error("closed"))),
    probe: vi.fn().mockResolvedValue(undefined),
    rtt: () => 10,
    rttSample: () => ({ sample: rtt(), count: ++samples }),
    measure: vi.fn(),
    streams: () => 0,
    openStream: vi.fn(() => {
      if (going) throw new GoingAway();
      return { id: 1 } as unknown as Stream;
    }),
    acceptStream: () =>
      new Promise<Stream>((resolve, reject) => {
        takers.push(resolve);
        void closed.promise.then(reject);
      }),
    push: (st: Stream) => takers.shift()!(st),
    peerGoesAway: () => {
      going = true;
      away.resolve();
    },
  };
  return conn as unknown as FakeConn;
}

const owners = () =>
  [keyA, keyB].map((noiseKey, i) => ({
    noiseKey,
    nodeId: new Uint8Array(16).fill(i + 1),
    endpoints: [`ws://node${i}.test`],
    relays: [],
    conflict: false,
  }));
const roster = {
  domain: "keywire",
  owners,
  services: () => [],
  credentials: () => [],
  admitted: (key: Uint8Array) =>
    key.every((x, i) => x === member[i])
      ? { role: "member", name: "Member" }
      : owners().some((o) => o.noiseKey.every((x, i) => x === key[i]))
        ? { role: "owner", name: "Node" }
        : undefined,
} as unknown as Roster;

// client is passive unless passive is false: most tests connect on demand.
function client(
  direct: (url: string) => Promise<Conn>,
  retryMinMs = 1000,
  forwarded: (conn: Conn, opts: DialOptions) => Promise<Conn> = () =>
    Promise.reject(new Error("no forwarding")),
  passive = true,
  member?: Dialers["member"],
  options: Partial<ClientOptions> = {},
) {
  return new Client({
    app: "test",
    network: new Uint8Array(32),
    keypair: { publicKey: self } as never,
    roster,
    events: null,
    passive,
    retryMinMs,
    dialers: {
      direct: (url) => direct(url),
      forwarded,
      ...(member && { member }),
      relay: () => Promise.reject(new Error("no relay")),
    },
    ...options,
  });
}

afterEach(() => {
  vi.useRealTimers();
});

test("callers share one attempt to connect", async () => {
  let made = 0;
  const c = client(async () => {
    made++;
    await new Promise((r) => setTimeout(r, 5));
    return fakeConn(keyA);
  });
  const streams = await Promise.all([c.openStream(keyA), c.openStream(keyA), c.ready(keyA)]);
  expect(streams[0]).toBeDefined();
  expect(made).toBe(1);
  c.close();
});

test("an aborted wait leaves the shared attempt to the others", async () => {
  const c = client(async () => {
    await new Promise((r) => setTimeout(r, 10));
    return fakeConn(keyA);
  });
  const abort = new AbortController();
  const first = c.ready(keyA, abort.signal);
  const second = c.ready(keyA);
  abort.abort(new Error("gave up"));
  await expect(first).rejects.toThrow("gave up");
  await second;
  expect(c.peers()).toHaveLength(1);
  c.close();
});

test("every Node is kept connected unless the Client is passive", async () => {
  vi.useFakeTimers();
  const dialed: string[] = [];
  const passive = client(async (url) => {
    dialed.push(url);
    return fakeConn(url.includes("node0") ? keyA : keyB);
  });
  await vi.advanceTimersByTimeAsync(0);
  expect(dialed).toEqual([]);
  passive.close();
  const c = client(
    async (url) => {
      dialed.push(url);
      return fakeConn(url.includes("node0") ? keyA : keyB);
    },
    1000,
    undefined,
    false,
  );
  await vi.advanceTimersByTimeAsync(0);
  expect(dialed.sort()).toEqual(["ws://node0.test", "ws://node1.test"]);
  expect(c.peers()).toHaveLength(2);
  c.close();
});

test("a kept Node is reached again after its connection ends", async () => {
  vi.useFakeTimers();
  const conns: FakeConn[] = [];
  const c = client(
    async (url) => {
      // The other Node stays unreachable.
      if (!url.includes("node0")) throw new Error("unreachable");
      const conn = fakeConn(keyA);
      conns.push(conn);
      return conn;
    },
    1000,
    undefined,
    false,
  );
  const seen: number[] = [];
  c.watch((peers) => seen.push(peers.length));
  await vi.advanceTimersByTimeAsync(0);
  expect(conns).toHaveLength(1);
  // A connection that lasted is replaced at once; one that fails soon
  // after it is made, after the retry wait.
  await vi.advanceTimersByTimeAsync(30_000);
  conns[0]!.close();
  await vi.advanceTimersByTimeAsync(0);
  expect(conns).toHaveLength(2);
  conns[1]!.close();
  await vi.advanceTimersByTimeAsync(700);
  expect(conns).toHaveLength(2);
  expect(c.peers()).toHaveLength(0);
  await vi.advanceTimersByTimeAsync(600);
  expect(conns).toHaveLength(3);
  expect(c.peers()).toHaveLength(1);
  expect(seen.at(-1)).toBe(1);
  c.close();
});

test("a connection the Node went away on takes no new streams", async () => {
  const conns: FakeConn[] = [];
  const c = client(async () => {
    const conn = fakeConn(keyA);
    conns.push(conn);
    return conn;
  });
  await c.openStream(keyA);
  conns[0]!.peerGoesAway();
  await new Promise((r) => setTimeout(r, 0));
  await c.openStream(keyA);
  expect(conns).toHaveLength(2);
  expect(conns[1]!.openStream).toHaveBeenCalledOnce();
  c.close();
});

test("a connection silent but kept for its streams takes no new stream, and is not closed", async () => {
  const conns: FakeConn[] = [];
  const c = client(async () => {
    const conn = fakeConn(keyA);
    conns.push(conn);
    return conn;
  });
  await c.openStream(keyA);
  conns[0]!.goesSilent();
  await c.openStream(keyA);
  expect(conns).toHaveLength(2);
  expect(conns[1]!.openStream).toHaveBeenCalledOnce();
  // This device made it: it goes away, to end once its streams do.
  expect(conns[0]!.goAway).toHaveBeenCalledOnce();
  expect(conns[0]!.close).not.toHaveBeenCalled();
  c.close();
});

test("streams Nodes open are taken in turn", async () => {
  const conns = new Map<string, FakeConn>();
  const c = client(async (url) => {
    const conn = fakeConn(url.includes("node0") ? keyA : keyB);
    conns.set(url, conn);
    return conn;
  });
  await c.ready(keyA);
  await c.ready(keyB);
  const a = conns.get("ws://node0.test")!;
  const b = conns.get("ws://node1.test")!;
  const st = (id: number) => ({ id, reset: vi.fn() }) as unknown as Stream;
  const tick = () => new Promise((r) => setTimeout(r, 0));
  a.push(st(1));
  await tick();
  a.push(st(2));
  await tick();
  b.push(st(3));
  await new Promise((r) => setTimeout(r, 0));
  const order = [];
  for (let i = 0; i < 3; i++) order.push((await c.acceptStream()).stream.id);
  expect(order).toEqual([1, 3, 2]);
  c.close();
});

test("finds unreachable a key it is not connected to that the roster does not admit, and refuses itself", async () => {
  const c = client(async () => fakeConn(keyA));
  // As Go, which may hold a guest by such a key.
  await expect(c.openStream(new Uint8Array(32).fill(5))).rejects.toMatchObject({
    code: "unreachable",
  });
  await expect(c.ready(self)).rejects.toMatchObject({ code: "self" });
  c.close();
});

test("reaches a service at its endpoints, unless in conflict, and does not keep it connected", async () => {
  const key = new Uint8Array(32).fill(6);
  const service = {
    noiseKey: key,
    nodeId: new Uint8Array(16).fill(6),
    endpoints: ["ws://service.test"],
    relays: [],
    conflict: false,
  };
  const dialed: string[] = [];
  const c = client(
    async (url) => {
      dialed.push(url);
      return fakeConn(url === "ws://service.test" ? key : keyA);
    },
    1000,
    undefined,
    false,
    undefined,
    { roster: { ...roster, owners: () => [], services: () => [service] } as unknown as Roster },
  );
  expect(dialed).toEqual([]);
  await c.ready(key);
  expect(dialed).toEqual(["ws://service.test"]);
  c.close();

  const conflicted = client(async () => fakeConn(key), 1000, undefined, true, undefined, {
    roster: {
      ...roster,
      services: () => [{ ...service, conflict: true }],
    } as unknown as Roster,
  });
  await expect(conflicted.ready(key)).rejects.toMatchObject({ code: "conflicted-node" });
  conflicted.close();
});

test("a failed attempt is not kept: the next one tries again", async () => {
  let listed = false;
  const c = new Client({
    app: "test",
    network: new Uint8Array(32),
    keypair: { publicKey: self } as never,
    roster: {
      domain: "keywire",
      owners: () => (listed ? owners() : []),
      services: () => [],
      credentials: () => [],
      admitted: (key: Uint8Array) => (listed ? roster.admitted(key, 0) : undefined),
    } as unknown as Roster,
    events: null,
    passive: true,
    dialers: {
      direct: async () => fakeConn(keyA),
      forwarded: () => Promise.reject(new Error("no forwarding")),
      relay: () => Promise.reject(new Error("no relay")),
    },
  });
  await expect(c.ready(keyA)).rejects.toMatchObject({ code: "unreachable" });
  listed = true;
  await c.ready(keyA);
  c.close();
});

test("close ends connections the Node went away on", async () => {
  const conn = fakeConn(keyA);
  const c = client(async () => conn);
  await c.ready(keyA);
  conn.peerGoesAway();
  await new Promise((r) => setTimeout(r, 0));
  expect(c.peers()).toHaveLength(0);
  c.close();
  expect(conn.close).toHaveBeenCalled();
});

test("reaches a member through the Nodes it is connected to, by key", async () => {
  const forwarded = vi.fn();
  const dialMember = vi.fn(async (vias: Conn[], _opts: DialOptions) => ({
    conn: fakeConn(member) as Conn,
    carrier: vias[0]!,
  }));
  const nodeA = fakeConn(keyA);
  const c = client(async () => nodeA, 1000, forwarded, true, dialMember);
  await c.ready(keyA);
  await c.openStream(member);
  expect(forwarded).not.toHaveBeenCalled();
  expect(dialMember).toHaveBeenCalledOnce();
  expect(dialMember.mock.calls[0]![0]).toEqual([nodeA]);
  expect(dialMember.mock.calls[0]![1].remote).toEqual(member);
  expect(c.peers().find((p) => p.key[0] === 3)?.path).toBe("forwarded");
  c.close();
});

test("a member no connected Node holds is unreachable", async () => {
  const c = client(
    async () => fakeConn(keyA),
    1000,
    async () => {
      throw new Error("not held");
    },
  );
  await expect(c.openStream(member)).rejects.toMatchObject({ code: "unreachable" });
  await c.ready(keyA);
  await expect(c.openStream(member)).rejects.toMatchObject({ code: "unreachable" });
  c.close();
});

test("a Node no path reaches is unreachable, wrapping why the last path failed", async () => {
  const c = client(async () => {
    throw new KeywireError("busy", "test");
  });
  const failed = await c.ready(keyA).catch((e: unknown) => e);
  expect(failed).toMatchObject({ code: "unreachable" });
  expect(isKeywireError(failed, "busy")).toBe(true);
  c.close();
});

// handlerOf is the handler last registered for service on conn.
function handlerOf(conn: Conn, service: number): (stream: Stream) => void {
  const calls = vi
    .mocked(registerService)
    .mock.calls.filter(([c, s]) => c === conn && s === service);
  return calls.at(-1)![2] as (stream: Stream) => void;
}

const stalled = () =>
  ({
    read: () => new Promise(() => {}),
    write: async () => {},
    keep: () => {},
    reset: vi.fn(),
  }) as unknown as Stream & { reset: ReturnType<typeof vi.fn> };

test("takes forwards on every connection while its peer is an owner, within pendingHandshakes", async () => {
  const nodeA = fakeConn(keyA);
  const nodeB = fakeConn(keyB);
  const fromMember = fakeConn(member);
  const c = client(
    async (url) => (url.includes("node0") ? nodeA : nodeB),
    1000,
    undefined,
    true,
    async (vias) => ({ conn: fromMember, carrier: vias[0]! }),
    { pendingHandshakes: 1 },
  );
  await c.ready(keyA);
  await c.ready(keyB);
  await c.ready(member);
  // A member forwards nothing: its stream is reset, though it has the
  // service.
  const refused = stalled();
  handlerOf(fromMember, 3)(refused);
  expect(refused.reset).toHaveBeenCalledWith(CODE_CANCEL);
  // One handshake in progress, over A, takes the one slot: B's waits.
  const first = stalled();
  handlerOf(nodeA, 3)(first);
  expect(first.reset).not.toHaveBeenCalled();
  const second = stalled();
  handlerOf(nodeB, 3)(second);
  expect(second.reset).toHaveBeenCalledWith(CODE_CANCEL);
  c.close();
});

test("what an extension throws goes to onError, failing neither the stream's peer nor the Client", async () => {
  const errors: unknown[] = [];
  const conn = fakeConn(keyA);
  const c = client(async () => conn, 1000, undefined, true, undefined, {
    onError: (e) => errors.push(e),
    // This device is admitted too, as a member, so that extensions run.
    roster: {
      ...roster,
      owners,
      credentials: () => [],
      admitted: (key: Uint8Array, now: number) =>
        key.every((x) => x === 9) ? { role: "member", name: "Self" } : roster.admitted(key, now),
    } as unknown as Roster,
    extensions: [
      {
        service: 16,
        connected: () => {
          throw new Error("connected");
        },
        serve: () => {
          throw new Error("serve");
        },
      },
    ],
  });
  await c.ready(keyA);
  expect(c.peers().map((p) => p.key[0])).toEqual([1]);
  const calls = vi.mocked(serveExtension).mock.calls.filter(([cn]) => cn === conn);
  const stream = stalled();
  (calls.at(-1)![2] as (stream: Stream) => void)(stream);
  expect(stream.reset).toHaveBeenCalledWith(CODE_CANCEL);
  expect(errors.map((e) => (e as Error).message)).toEqual(["connected", "serve"]);
  c.close();
});

// What opening succeeds on is tested against the Go Node, over real
// connections (state/interop.test.ts); here, what is refused first.
test("openExtensionStream refuses a service the Client runs no extension of, and a device not admitted itself", async () => {
  const admitted = {
    ...roster,
    owners,
    credentials: () => [],
    admitted: (key: Uint8Array, now: number) =>
      key.every((x) => x === 9) ? { role: "member", name: "Self" } : roster.admitted(key, now),
  } as unknown as Roster;
  const c = client(async () => fakeConn(keyA), 1000, undefined, true, undefined, {
    roster: admitted,
    extensions: [{ service: 16, serve: () => {} }],
  });
  await expect(c.openExtensionStream(keyA, 17)).rejects.toMatchObject({ code: "not-extension" });
  c.close();
  const outsider = client(async () => fakeConn(keyA), 1000, undefined, true, undefined, {
    extensions: [{ service: 16, serve: () => {} }],
  });
  await expect(outsider.openExtensionStream(keyA, 16)).rejects.toMatchObject({
    code: "not-extension",
  });
  outsider.close();
});

test("tells of the devices it is trying to reach: dialing, then waiting, with the failures", async () => {
  vi.useFakeTimers();
  let up = false;
  let gate = Promise.withResolvers<void>();
  const c = client(
    async (url) => {
      if (!url.includes("node0")) throw new Error("unreachable");
      await gate.promise;
      if (!up) throw new Error("unreachable");
      return fakeConn(keyA);
    },
    1000,
    undefined,
    false,
  );
  const told: number[][] = [];
  c.watch((_peers, reaching) => told.push(reaching.filter((r) => r.dialing).map((r) => r.key[0]!)));
  await vi.advanceTimersByTimeAsync(0);
  // The first Node's attempt hangs: it is dialing; the other failed at
  // once and waits.
  expect(told.at(-1)).toEqual([1]);
  const other = c.reaching().find((r) => r.key[0] === 2)!;
  expect(other).toMatchObject({ dialing: false, failures: 1 });
  expect(other.retryAtMs).toBeGreaterThanOrEqual(Date.now());
  gate.resolve();
  await vi.advanceTimersByTimeAsync(0);
  const waiting = c.reaching().find((r) => r.key[0] === 1)!;
  expect(waiting).toMatchObject({ dialing: false, failures: 1 });
  expect(told.at(-1)).toEqual([]);
  up = true;
  gate = Promise.withResolvers<void>();
  gate.resolve();
  await vi.advanceTimersByTimeAsync(waiting.retryAtMs! - Date.now() + 1);
  expect(c.peers()).toHaveLength(1);
  // Connected, it is no longer reaching; the other still is.
  expect(c.reaching().map((r) => r.key[0])).toEqual([2]);
  const [peer] = c.peers();
  expect(peer).toMatchObject({ path: "direct", rtt: 10 });
  expect(peer!.via).toBeUndefined();
  c.close();
});

test("tells what carries a forwarded path", async () => {
  const dialMember = vi.fn(async (vias: Conn[], _opts: DialOptions) => ({
    conn: fakeConn(member) as Conn,
    carrier: vias[0]!,
  }));
  const c = client(async () => fakeConn(keyA), 1000, undefined, true, dialMember);
  await c.ready(keyA);
  await c.openStream(member);
  const via = c.peers().find((p) => p.key[0] === 3)?.via;
  expect(via).toEqual({ carrier: keyA });
  expect(c.reaching()).toEqual([]);
  c.close();
});

// Measured paths (spec/paths.md): node0 (keyA) is reached directly over a
// path of direct ms, and node1 (keyB) over a fast one, through which
// keyA is forwarded over a path of forwarded ms.
function measuredClient(
  direct: () => number,
  forwarded: () => number,
  options: Partial<ClientOptions> = {},
) {
  const conns = { direct: [] as FakeConn[], forwarded: [] as FakeConn[], carriers: [] as Conn[] };
  const c = client(
    async (url) => {
      const conn = url.includes("node0") ? fakeConn(keyA, direct) : fakeConn(keyB, () => 5);
      if (url.includes("node0")) conns.direct.push(conn);
      return conn;
    },
    1000,
    async (carrier, opts) => {
      expect(opts.remote).toEqual(keyA);
      conns.carriers.push(carrier);
      const conn = fakeConn(keyA, forwarded);
      conns.forwarded.push(conn);
      return conn;
    },
    true,
    undefined,
    options,
  );
  return { c, conns };
}

const pathOf = (c: Client, key: Uint8Array) =>
  c.peers().find((p) => p.key.every((x, i) => x === key[i]))?.path;

test("moves new streams to a forwarded path measured clearly faster, keeping the direct one", async () => {
  vi.useFakeTimers();
  const { c, conns } = measuredClient(
    () => 150,
    () => 20,
  );
  await c.ready(keyB);
  await c.openStream(keyA);
  expect(pathOf(c, keyA)).toBe("direct");
  await vi.advanceTimersByTimeAsync(60_000);
  // Brought up through the other Node, measured, and moved to once.
  expect(conns.forwarded).toHaveLength(1);
  expect(conns.carriers[0]!.peer).toEqual(keyB);
  expect(pathOf(c, keyA)).toBe("forwarded");
  expect(conns.direct[0]!.goAway).not.toHaveBeenCalled();
  expect(conns.direct[0]!.measure).toHaveBeenCalled();
  await c.openStream(keyA);
  expect(conns.forwarded[0]!.openStream).toHaveBeenCalledOnce();
  expect(conns.direct[0]!.openStream).toHaveBeenCalledOnce();
  // When the faster path ends, new streams go back to the direct one.
  conns.forwarded[0]!.close();
  await vi.advanceTimersByTimeAsync(0);
  expect(pathOf(c, keyA)).toBe("direct");
  c.close();
});

test.each([
  // 50 ms faster, but only 25%.
  ["under 30 percent", 200, 150],
  // 45% faster, but only by 18 ms.
  ["under 20 ms", 40, 22],
])(
  "stays on the path in use when another is %s faster, and lets that go",
  async (_, direct, forwarded) => {
    vi.useFakeTimers();
    const { c, conns } = measuredClient(
      () => direct,
      () => forwarded,
    );
    await c.ready(keyB);
    await c.openStream(keyA);
    const paths: (string | undefined)[] = [];
    c.watch(() => paths.push(pathOf(c, keyA)));
    await vi.advanceTimersByTimeAsync(60_000);
    expect(conns.forwarded).toHaveLength(1);
    expect(new Set(paths)).toEqual(new Set(["direct"]));
    // Neither faster nor carrying anything, the alternate went away.
    expect(conns.forwarded[0]!.goAway).toHaveBeenCalled();
    c.close();
  },
);

test("jitter does not move new streams back and forth", async () => {
  vi.useFakeTimers();
  // As fast on average, each sample up to 25% either way, and for 8 s in
  // every 40 much faster: less than the window.
  let seed = 1;
  const jitter = () => {
    seed = (seed * 1103515245 + 12345) % 2 ** 31;
    return 75 + (seed % 51);
  };
  const { c } = measuredClient(
    () => 100,
    () => (Date.now() % 40_000 >= 30_000 && Date.now() % 40_000 < 38_000 ? 20 : jitter()),
  );
  await c.ready(keyB);
  let changes = 0;
  let last: string | undefined;
  c.watch(() => {
    const path = pathOf(c, keyA);
    if (last !== undefined && path !== last) changes++;
    last = path;
  });
  // Kept in use throughout.
  for (let i = 0; i < 18; i++) {
    await c.openStream(keyA);
    await vi.advanceTimersByTimeAsync(10_000);
  }
  expect(last).toBe("direct");
  expect(changes).toBe(0);
  c.close();
});

test("with pathRtt disabled, brings up no other path", async () => {
  vi.useFakeTimers();
  const { c, conns } = measuredClient(
    () => 150,
    () => 20,
    { pathRtt: { disabled: true } },
  );
  await c.ready(keyB);
  await c.openStream(keyA);
  await vi.advanceTimersByTimeAsync(60_000);
  expect(conns.forwarded).toHaveLength(0);
  expect(pathOf(c, keyA)).toBe("direct");
  c.close();
});

test("keeps at most pathRtt.alternates of its own, the one in use among them", async () => {
  vi.useFakeTimers();
  // Three Nodes besides the target to go through.
  const keys = [keyA, keyB, new Uint8Array(32).fill(4), new Uint8Array(32).fill(5)];
  const four = {
    ...roster,
    owners: () =>
      keys.map((noiseKey, i) => ({
        noiseKey,
        nodeId: new Uint8Array(16).fill(i + 1),
        endpoints: [`ws://node${i}.test`],
        relays: [],
        conflict: false,
      })),
    admitted: () => ({ role: "owner", name: "Node" }),
  } as unknown as Roster;
  const forwarded: FakeConn[] = [];
  const c = client(
    async (url) => {
      const i = Number(url.match(/node(\d)/)![1]);
      return fakeConn(keys[i]!, () => (i === 0 ? 150 : 5));
    },
    1000,
    // Each forwarded path is clearly faster than the direct one, but none
    // than another: more are looked for after each idle one is let go.
    async () => {
      const conn = fakeConn(keyA, () => 60);
      forwarded.push(conn);
      return conn;
    },
    true,
    undefined,
    { roster: four },
  );
  for (const key of keys.slice(1)) await c.ready(key);
  let most = 0;
  for (let i = 0; i < 60; i++) {
    await c.openStream(keyA);
    await vi.advanceTimersByTimeAsync(30_000);
    const alive = forwarded.filter(
      (f) =>
        !(f.goAway as ReturnType<typeof vi.fn>).mock.calls.length &&
        !(f.close as ReturnType<typeof vi.fn>).mock.calls.length,
    ).length;
    most = Math.max(most, alive);
  }
  expect(pathOf(c, keyA)).toBe("forwarded");
  expect(forwarded.length).toBeGreaterThan(2);
  expect(most).toBe(2);
  c.close();
});

test("measures no longer once the device is not in use", async () => {
  vi.useFakeTimers();
  const { c, conns } = measuredClient(
    () => 150,
    () => 20,
  );
  await c.ready(keyB);
  await c.openStream(keyA);
  await vi.advanceTimersByTimeAsync(60_000);
  expect(pathOf(c, keyA)).toBe("forwarded");
  // A stream holds the alternate; nothing is opened from here on.
  (conns.forwarded[0] as { streams: () => number }).streams = () => 1;
  await vi.advanceTimersByTimeAsync(6 * 60_000);
  const direct = conns.direct[0]!.measure as ReturnType<typeof vi.fn>;
  direct.mockClear();
  await vi.advanceTimersByTimeAsync(60_000);
  expect(direct).not.toHaveBeenCalled();
  c.close();
});
