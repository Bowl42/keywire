import { afterEach, describe, expect, test, vi } from "vitest";
import { KeywireError } from "../errors.ts";
import type { ExtensionLink } from "../extension.ts";
import {
  Failure,
  InvalidExchange,
  StateFull,
  Stopped,
  TooManyPending,
  Uncertain,
} from "./errors.ts";
import {
  type BlobRead,
  type BlobStreamSource,
  type CommandOutcome,
  type FeedCursor,
  type FeedEntry,
  type FeedHandler,
  Mirror,
  newCommandId,
  type OutcomeStatus,
  type PendingCommand,
  type Remote,
} from "./remote.ts";
import type { StateOptions } from "./state.ts";
import { type Device, device, fromText, text } from "./test-links.ts";
import { hashList, TestNode } from "./test-node.ts";
import { type Body, CODE_SLOW, MAX_VARIANT } from "./wire.ts";

const payload = (...f: string[]) => text.encode(f.join("\0"));
const unique = (p: string) => `${p}-${crypto.randomUUID()}`;

const open: Device[] = [];
afterEach(async () => {
  for (const d of open.splice(0)) await d.state.close();
});

async function client(opts: Partial<StateOptions> = {}): Promise<Device> {
  const d = await device({ collections: [], ...opts }, "member");
  open.push(d);
  await d.state.ready();
  return d;
}

// setup is a client with a Remote to node, linked.
async function setup(opts: Partial<StateOptions> = {}) {
  const node = new TestNode();
  const d = await client(opts);
  const r = d.state.node(node.key);
  node.link(d.ext);
  await expect.poll(() => r.state).toBe("connected");
  return { node, d, r };
}

const text1 = (r: { data: Uint8Array } | undefined) => r && fromText.decode(r.data);

describe("mirrors", () => {
  test("mirror a collection: snapshot, then changes; an empty one is told caught up", async () => {
    const { node, r } = await setup();
    const coll = unique("coll");
    node.put(coll, "a", "1");
    node.put(coll, "b", "1");
    const m = r.mirror(coll);
    await expect.poll(() => m.synced && m.size === 2).toBe(true);
    node.put(coll, "a", "2");
    node.delete(coll, "b");
    await expect.poll(() => m.size === 1 && text1(m.get("a")) === "2").toBe(true);
    let told = 0;
    const e = r.mirror(unique("empty"), () => told++);
    await expect.poll(() => told).toBeGreaterThan(0);
    expect(e.synced).toBe(true);
    expect(e.size).toBe(0);
  });

  test("keep mirroring across links, with commands sent while unlinked", async () => {
    const { node, d, r } = await setup();
    const coll = unique("coll");
    await r.command("put", payload(coll, "a", "1"));
    const m = r.mirror(coll);
    await expect.poll(() => m.synced && m.size === 1).toBe(true);
    node.drop();
    expect(r.state).toBe("waiting");
    const offline = r.command("put", payload(coll, "b", "1"));
    node.link(d.ext);
    expect(await offline).toEqual({ accepted: true, result: new Uint8Array() });
    await expect.poll(() => m.get("b") !== undefined).toBe(true);
  });

  test("WaitingSubscriptionsHoldOnlyRows: unlinked, a mirror keeps its rows and resumes once", async () => {
    const { node, d, r } = await setup();
    const coll = unique("coll");
    node.put(coll, "a", "1");
    let told = 0;
    const m = r.mirror(coll, () => told++);
    await expect.poll(() => m.synced && m.size === 1).toBe(true);
    node.drop();
    const before = told;
    // The Node changes many times while no link reaches it: nothing of it
    // is queued here; the mirror holds the rows it had.
    for (let i = 0; i < 1000; i++) node.put(coll, "a", String(i));
    node.put(coll, "b", "1");
    await new Promise((res) => setTimeout(res, 50));
    expect(told).toBe(before);
    expect(text1(m.get("a"))).toBe("1");
    expect(m.copy()?.seq).toBeLessThan(node.seq);
    // Linked again, it resumes from its cursor with what changed, at once.
    node.link(d.ext);
    await expect.poll(() => text1(m.get("a")) === "999" && m.size === 2).toBe(true);
    expect(told - before).toBeLessThanOrEqual(2);
  });

  test("a reset replaces rows whose version the new epoch reuses", async () => {
    const { node, d, r } = await setup();
    node.put("c", "row", "old");
    const m = r.mirror("c");
    await expect.poll(() => text1(m.get("row"))).toBe("old");
    const version = m.get("row")!.version;
    node.restart();
    node.seq = 0n;
    node.rows.clear();
    node.put("c", "row", "new");
    expect(node.rows.get("c")!.get("row")!.version).toBe(version);
    node.link(d.ext);
    await expect.poll(() => text1(m.get("row"))).toBe("new");
  });

  test("a mirror started from a copy shows it until the Node, asked from it, catches it up", async () => {
    const node = new TestNode();
    node.put("c", "kept", "now");
    const d = await client();
    const r = d.state.node(node.key);
    const changes: unknown[] = [];
    const m = r.mirror("c", (c) => changes.push(c), {
      node: node.key,
      collection: "c",
      epoch: new Uint8Array(16).fill(1),
      seq: 0n,
      rows: [
        { id: "kept", version: 1n, data: text.encode("then"), deleted: false },
        { id: "gone", version: 1n, data: text.encode("x"), deleted: false },
      ],
    });
    expect(m.synced).toBe(true);
    expect(m.live).toBe(false);
    expect(text1(m.get("gone"))).toBe("x");
    node.link(d.ext);
    await expect.poll(() => m.live).toBe(true);
    expect(text1(m.get("kept"))).toBe("now");
    expect(m.get("gone")).toBeUndefined();
    expect(changes).toContainEqual({
      upserted: [expect.objectContaining({ id: "kept" })],
      removed: ["gone"],
    });
    const copy = m.copy()!;
    expect(copy.node).toEqual(node.key);
    expect(copy.rows.map((x) => x.id)).toEqual(["kept"]);
    // A copy taken is the mirror's to restart from, on a Remote of its own.
    r.close();
    const again = d.state.node(node.key).mirror("c", undefined, copy);
    expect(text1(again.get("kept"))).toBe("now");
  });

  test("MirrorCopyCheckedBeforeHeld, QueryArgsAndImportedRowsCopied", async () => {
    const node = new TestNode();
    const d = await client({ mirrorRows: 2 });
    const r = d.state.node(node.key);
    const good = {
      node: node.key,
      collection: "c",
      epoch: new Uint8Array(16),
      seq: 1n,
      rows: [{ id: "a", version: 1n, data: text.encode("1"), deleted: false }],
    };
    for (const bad of [
      { ...good, node: new Uint8Array(32) },
      { ...good, collection: "d" },
      { ...good, epoch: new Uint8Array(15) },
      { ...good, rows: [...good.rows, ...good.rows] },
      { ...good, rows: [{ ...good.rows[0]!, deleted: true }] },
      { ...good, rows: [{ ...good.rows[0]!, id: "" }] },
      {
        ...good,
        rows: ["a", "b", "c"].map((id) => ({
          id,
          version: 1n,
          data: new Uint8Array(1),
          deleted: false,
        })),
      },
    ])
      expect(
        () => r.mirror("c", undefined, bad),
        JSON.stringify(bad, (_, v) => (typeof v === "bigint" ? `${v}` : v)),
      ).toThrow(RangeError);
    const view = new Uint8Array(1 << 16).subarray(0, 1);
    view[0] = 49;
    const m = r.mirror("c", undefined, { ...good, rows: [{ ...good.rows[0]!, data: view }] });
    view[0] = 9;
    expect(m.get("a")!.data).toEqual(text.encode("1"));
    expect(m.get("a")!.data.buffer.byteLength).toBe(1);
  });

  test("ResetHoldsOnlyHeldIds: deletions of rows never held, over many reset batches", async () => {
    const { node, r } = await setup({ mirrorRows: 2 });
    const epoch = new Uint8Array(16).fill(5);
    const sent = Promise.withResolvers<void>();
    node.subscribeHook = async (send) => {
      await send({
        reset: true,
        rows: [{ id: "a", version: 1n, data: text.encode("1"), deleted: false }],
        cursor: { epoch, seq: 1n },
        synced: true,
      });
      for (let i = 0; i < 20; i++)
        await send({
          reset: i % 2 === 0,
          rows: Array.from({ length: 500 }, (_, j) => ({
            id: `gone-${i}-${j}`,
            version: BigInt(2 + j),
            data: new Uint8Array(0),
            deleted: true,
          })),
          cursor: { epoch, seq: 600n },
          synced: false,
        });
      sent.resolve();
      await new Promise(() => {});
    };
    const m = r.mirror("c");
    await sent.promise;
    await expect.poll(() => m.size).toBe(1);
    expect(m.error).toBeUndefined();
    expect(Mirror.staleIds(m)).toBeLessThanOrEqual(2);
  });

  test("MirrorLimitsFailTheMirror, CopyUnavailableDuringReset", async () => {
    const { node, r } = await setup({ mirrorRows: 2 });
    node.put("c", "a", "1");
    node.put("c", "b", "1");
    const m = r.mirror("c");
    await expect.poll(() => m.synced).toBe(true);
    expect(m.copy()).toBeDefined();
    node.put("c", "c", "1");
    await expect.poll(() => m.error).toBeInstanceOf(StateFull);
    // The batch past the limits was taken whole or not at all.
    expect(m.size).toBe(2);
  });
});

describe("logs", () => {
  test("follow a log from its tail and resume without gaps", async () => {
    const { node, d, r } = await setup();
    const log = unique("log");
    node.append(log, "0", "1", "2", "3", "4");
    const got: string[] = [];
    let resets = 0;
    const sub = r.log(
      log,
      {
        reset: () => {
          resets++;
          got.length = 0;
        },
        entries: (offset, entries) => {
          expect(offset).toBe(BigInt(got.length + 2));
          got.push(...entries.map((e) => fromText.decode(e)));
        },
      },
      { tail: 3 },
    );
    await expect.poll(() => got.length).toBe(3);
    expect(got).toEqual(["2", "3", "4"]);
    node.drop();
    node.append(log, "5");
    node.link(d.ext);
    await expect.poll(() => got.length).toBe(4);
    expect(got).toEqual(["2", "3", "4", "5"]);
    expect(resets).toBe(1);
    expect(sub.offset).toBe(6n);
  });

  test("read earlier entries of a log, once; another epoch is stale", async () => {
    const { node, r } = await setup();
    const log = unique("log");
    node.append(log, "0", "1", "2", "3", "4");
    let epoch: Uint8Array = new Uint8Array(0);
    let from = -1n;
    r.log(
      log,
      {
        reset: (offset, e) => {
          epoch = e;
          from = offset;
        },
        entries: () => {},
      },
      { tail: 2 },
    );
    await expect.poll(() => from).toBe(3n);
    const earlier = await r.readLog(log, epoch, from, 2);
    expect(earlier.offset).toBe(1n);
    expect(earlier.entries.map((e) => fromText.decode(e))).toEqual(["1", "2"]);
    await expect(r.readLog(log, new Uint8Array(16), from, 2)).rejects.toMatchObject({
      code: "stale",
    });
  });

  test("LogsPerRemoteBounded", async () => {
    const { r } = await setup({ maxLogs: 1, maxMirrors: 1 });
    const l = r.log("a", { entries: () => {} });
    expect(() => r.log("b", { entries: () => {} })).toThrow(StateFull);
    r.mirror("m");
    expect(() => r.mirror("n")).toThrow(StateFull);
    l.close();
    r.log("b", { entries: () => {} });
  });
});

describe("feeds", () => {
  const E1 = new Uint8Array(16).fill(1);
  const E2 = new Uint8Array(16).fill(2);
  const C: FeedCursor = { epoch: E1, seq: 10n };
  interface BatchInit {
    reset?: boolean;
    epoch?: Uint8Array;
    entries?: { seq: bigint; timeMs?: bigint; data?: Uint8Array }[];
    next: bigint;
    missed?: bigint;
    synced?: boolean;
  }
  const batch = (b: BatchInit): Body => ({
    case: "feed",
    value: {
      reset: b.reset ?? false,
      epoch: b.epoch ?? E1,
      entries: (b.entries ?? []).map((e) => ({
        seq: e.seq,
        timeMs: e.timeMs ?? 1000n,
        data: e.data ?? text.encode(`e${e.seq}`),
      })),
      next: b.next,
      missed: b.missed ?? 0n,
      synced: b.synced ?? false,
    },
  });
  // A step sends a batch, ends the stream, cuts it off as stalled, or
  // waits for a promise.
  type Step = Body | "end" | "stall" | Promise<unknown>;

  // script has the Node answer each feed request with the next steps, then
  // hold the stream until the client ends it: requests are those asked,
  // ended counts the streams the client reset or closed.
  function script(node: TestNode, ...steps: Step[][]) {
    const requests: { epoch: Uint8Array; after: bigint; limit?: bigint }[] = [];
    const seen = { ended: 0 };
    node.feedHook = async (c, req) => {
      requests.push(req.value);
      for (const s of steps.shift() ?? []) {
        if (s === "end") return c.stream.closeWrite();
        if (s === "stall") return c.stream.reset(CODE_SLOW);
        if (s instanceof Promise) await s;
        else await c.send(s);
      }
      try {
        while (await c.stream.read());
      } catch {
        // Reset by the client.
      }
      seen.ended++;
    };
    return { requests, seen };
  }

  // follow records a subscription's calls.
  function follow(r: Remote, name: string, from?: FeedCursor) {
    const got = {
      resets: [] as Uint8Array[],
      batches: [] as {
        entries: FeedEntry[];
        cursor: FeedCursor;
        missed: bigint;
        synced: boolean;
      }[],
      stalled: 0,
    };
    const sub = r.feed(
      name,
      {
        reset: (epoch) => got.resets.push(epoch),
        entries: (entries, cursor, info) => got.batches.push({ entries, cursor, ...info }),
        stalled: () => got.stalled++,
      },
      from ? { from } : {},
    );
    return { sub, got };
  }

  test("follow a feed: entries pushed with seq and time, resumed from the cursor on a new link", async () => {
    const { node, d, r } = await setup();
    const { requests } = script(
      node,
      [batch({ reset: true, next: 2n, synced: true, entries: [{ seq: 1n }, { seq: 2n }] })],
      [batch({ next: 4n, synced: true, entries: [{ seq: 4n, timeMs: 5000n }] })],
    );
    const { sub, got } = follow(r, "f");
    expect(sub.cursor).toBeUndefined();
    await expect.poll(() => got.batches.length).toBe(1);
    expect(got.resets).toEqual([E1]);
    expect(got.batches[0]!.entries.map((e) => [e.seq, e.timeMs, fromText.decode(e.data)])).toEqual([
      [1n, 1000, "e1"],
      [2n, 1000, "e2"],
    ]);
    expect(sub.cursor).toEqual({ epoch: E1, seq: 2n });
    expect(requests[0]).toMatchObject({ feed: "f", epoch: new Uint8Array(0), after: 0n });
    node.drop();
    node.link(d.ext);
    await expect.poll(() => got.batches.length).toBe(2);
    expect(requests[1]).toMatchObject({ feed: "f", epoch: E1, after: 2n });
    // Only what came after, no reset; the gap at 3 is an entry withheld.
    expect(got.resets).toHaveLength(1);
    expect(got.batches[1]).toMatchObject({ missed: 0n, synced: true, cursor: { seq: 4n } });
    expect(got.batches[1]!.entries.map((e) => [e.seq, e.timeMs])).toEqual([[4n, 5000]]);
    expect(sub.error).toBeUndefined();
  });

  test("batches past a cursor: missed told, withheld entries passed, news without entries, a reset", async () => {
    const { node, r } = await setup();
    script(node, [
      batch({ missed: 3n, next: 15n, entries: [{ seq: 14n }, { seq: 15n }] }),
      batch({ next: 20n, synced: true }),
      batch({ next: 25n, entries: [{ seq: 22n }] }),
      batch({ reset: true, epoch: E2, next: 0n, synced: true }),
    ]);
    const { sub, got } = follow(r, "f", C);
    expect(sub.cursor).toEqual(C);
    await expect.poll(() => got.batches.length).toBe(4);
    expect(got.batches.map((b) => [b.missed, b.synced, b.cursor.seq, b.entries.length])).toEqual([
      [3n, false, 15n, 2],
      [0n, true, 20n, 0],
      [0n, false, 25n, 1],
      [0n, true, 0n, 0],
    ]);
    expect(got.resets).toEqual([E2]);
    expect(sub.cursor).toEqual({ epoch: E2, seq: 0n });
  });

  test("FeedBatchChecked: a batch out of order breaks the protocol and is never told", async () => {
    const { node, r } = await setup({ limits: { maxValue: 1024 } });
    const cases: { why: string; from?: FeedCursor; batches: Body[] }[] = [
      { why: "no reset with no cursor", batches: [batch({ next: 0n, synced: true })] },
      { why: "a reset that missed", batches: [batch({ reset: true, missed: 1n, next: 3n })] },
      {
        why: "another epoch without a reset",
        from: C,
        batches: [batch({ epoch: E2, next: 11n, entries: [{ seq: 11n }] })],
      },
      {
        why: "an epoch not 16 bytes",
        batches: [batch({ reset: true, epoch: new Uint8Array(15), next: 0n })],
      },
      {
        why: "a cursor behind what was missed",
        from: C,
        batches: [batch({ missed: 5n, next: 14n })],
      },
      {
        why: "an entry at the cursor",
        from: C,
        batches: [batch({ next: 11n, entries: [{ seq: 10n }] })],
      },
      {
        why: "an entry within what was missed",
        from: C,
        batches: [batch({ missed: 2n, next: 13n, entries: [{ seq: 12n }] })],
      },
      {
        why: "entries not ascending",
        from: C,
        batches: [batch({ next: 12n, entries: [{ seq: 12n }, { seq: 12n }] })],
      },
      {
        why: "an entry past the batch's cursor",
        from: C,
        batches: [batch({ next: 11n, entries: [{ seq: 12n }] })],
      },
      {
        why: "an entry at time 0",
        from: C,
        batches: [batch({ next: 11n, entries: [{ seq: 11n, timeMs: 0n }] })],
      },
      {
        why: "an entry past 2^53-1 ms",
        from: C,
        batches: [batch({ next: 11n, entries: [{ seq: 11n, timeMs: 1n << 53n }] })],
      },
      {
        why: "an entry past maxValue",
        from: C,
        batches: [batch({ next: 11n, entries: [{ seq: 11n, data: new Uint8Array(1025) }] })],
      },
      { why: "a cursor past 2^63-1", batches: [batch({ reset: true, next: 1n << 63n })] },
      {
        why: "a later batch with neither entries nor news",
        from: C,
        batches: [batch({ next: 10n }), batch({ next: 10n })],
      },
      {
        why: "the old epoch after a reset",
        from: C,
        batches: [
          batch({ reset: true, epoch: E2, next: 1n, entries: [{ seq: 1n }] }),
          batch({ next: 2n, entries: [{ seq: 2n }] }),
        ],
      },
      { why: "not a feed batch", batches: [{ case: "log", value: { epoch: E1 } }] },
    ];
    for (const c of cases) {
      const { seen } = script(node, c.batches);
      const { sub, got } = follow(r, unique("f"), c.from);
      await expect.poll(() => seen.ended, { message: c.why }).toBe(1);
      expect(got.batches.length, c.why).toBe(c.batches.length - 1);
      expect(sub.error, c.why).toBeUndefined();
      sub.close();
    }
    // At the limits, each is taken.
    script(node, [
      batch({
        reset: true,
        next: (1n << 63n) - 1n,
        entries: [{ seq: (1n << 63n) - 1n, timeMs: (1n << 53n) - 1n, data: new Uint8Array(1024) }],
      }),
    ]);
    const { got } = follow(r, unique("f"));
    await expect.poll(() => got.batches.length).toBe(1);
    expect(got.batches[0]!.entries[0]!.timeMs).toBe(Number.MAX_SAFE_INTEGER);
  });

  test("FeedStallResumes: a subscription the Node cut off, code 3, resumes from its cursor", async () => {
    const { node, r } = await setup();
    const taken = Promise.withResolvers<void>();
    const { requests } = script(
      node,
      [
        batch({ reset: true, next: 1n, synced: true, entries: [{ seq: 1n }] }),
        taken.promise,
        "stall",
      ],
      [batch({ next: 2n, synced: true, entries: [{ seq: 2n }] })],
    );
    const { sub, got } = follow(r, "f");
    await expect.poll(() => got.batches.length).toBe(1);
    taken.resolve();
    await expect.poll(() => got.stalled, { timeout: 5000 }).toBe(1);
    expect(sub.stalls).toBe(1);
    await expect.poll(() => got.batches.length, { timeout: 5000 }).toBe(2);
    expect(requests[1]).toMatchObject({ epoch: E1, after: 1n });
    expect(got.resets).toHaveLength(1);
    expect(sub.error).toBeUndefined();
  });

  test("a feed refused, or asked of a Node that knows no feeds, ends in error, never resumed", async () => {
    const { r } = await setup();
    const sub = r.feed("f", { entries: () => {} });
    await expect.poll(() => (sub.error as Failure | undefined)?.code).toBe("not_found");
    await expect(r.readFeed("f", undefined, 1)).rejects.toMatchObject({ code: "not_found" });
    // A Node from before feeds resets the request as malformed, code 0.
    const old = new TestNode();
    old.noFeeds = true;
    const d = await client();
    const o = d.state.node(old.key);
    old.link(d.ext);
    await expect.poll(() => o.state).toBe("connected");
    const v = o.feed("f", { entries: () => {} });
    await expect.poll(() => v.error).toBeInstanceOf(InvalidExchange);
    expect(v.error?.message).toMatch(/serve no feeds/);
    await expect(o.readFeed("f", undefined, 1)).rejects.toThrow(/serve no feeds/);
    // Past the retry delay the subscription asked once only.
    await new Promise((res) => setTimeout(res, 1500));
    expect(old.served.filter((x) => x.request === "subscribeFeed")).toHaveLength(1);
    expect(o.state).toBe("connected");
  });

  test("read a feed once: one batch, checked against the cursor given", async () => {
    const { node, r } = await setup();
    const { requests } = script(
      node,
      [
        batch({
          reset: true,
          next: 3n,
          synced: true,
          entries: [1n, 2n, 3n].map((seq) => ({ seq })),
        }),
        "end",
      ],
      [batch({ next: 12n, entries: [{ seq: 12n }] }), "end"],
      [batch({ reset: true, next: 1n, entries: [{ seq: 1n }] }), batch({ next: 1n }), "end"],
      [batch({ reset: true, next: 2n, entries: [{ seq: 1n }, { seq: 2n }] }), "end"],
      [batch({ next: 12n, entries: [{ seq: 12n }] }), "end"],
    );
    const all = await r.readFeed("f", undefined, 3);
    expect(all).toMatchObject({
      reset: true,
      missed: 0n,
      synced: true,
      cursor: { epoch: E1, seq: 3n },
    });
    expect(all.entries.map((e) => e.seq)).toEqual([1n, 2n, 3n]);
    expect(requests[0]).toMatchObject({ epoch: new Uint8Array(0), after: 0n, limit: 3n });
    const after = await r.readFeed("f", C, 2);
    expect(after.entries.map((e) => e.seq)).toEqual([12n]);
    expect(requests[1]).toMatchObject({ epoch: E1, after: 10n, limit: 2n });
    // More than one batch, more entries than the limit, or not past the
    // cursor given breaks the protocol.
    await expect(r.readFeed("f", undefined, 1)).rejects.toThrow(InvalidExchange);
    await expect(r.readFeed("f", undefined, 1)).rejects.toThrow(InvalidExchange);
    await expect(r.readFeed("f", undefined, 1)).rejects.toThrow(InvalidExchange);
    for (const [from, limit] of [
      [undefined, 0],
      [undefined, 1025],
      [undefined, 1.5],
      [{ epoch: new Uint8Array(15), seq: 0n }, 1],
      [{ epoch: E1, seq: -1n }, 1],
      [{ epoch: E1, seq: 1n << 63n }, 1],
      [{ epoch: E1, seq: 1 }, 1],
    ] as [FeedCursor | undefined, number][])
      await expect(r.readFeed("f", from, limit)).rejects.toThrow(RangeError);
    await expect(r.readFeed("", undefined, 1)).rejects.toThrow(RangeError);
    expect(requests).toHaveLength(5);
  });

  test("FeedsPerRemoteBounded, apart from logs; a cursor given is checked and copied", async () => {
    const { r } = await setup({ maxFeeds: 1, maxLogs: 1 });
    const f = r.feed("a", { entries: () => {} });
    expect(() => r.feed("b", { entries: () => {} })).toThrow(StateFull);
    r.log("l", { entries: () => {} });
    f.close();
    const epoch = new Uint8Array(E1);
    const g = r.feed("b", { entries: () => {} }, { from: { epoch, seq: 5n } });
    epoch.fill(9);
    expect(g.cursor).toEqual({ epoch: E1, seq: 5n });
    g.close();
    expect(() => r.feed("c", { entries: () => {} }, { from: { epoch: E1, seq: -1n } })).toThrow(
      RangeError,
    );
    expect(() => r.feed("c", {} as FeedHandler)).toThrow(TypeError);
    expect(() => r.feed("", { entries: () => {} })).toThrow(RangeError);
  });
});

describe("commands", () => {
  test("a command resent after a dropped link runs once; rejections and failures are told", async () => {
    const { node, d, r } = await setup();
    node.answer = false;
    const coll = unique("c");
    const done = r.command("put", payload(coll, "a", "1"));
    await expect.poll(() => node.ran).toBe(1);
    node.answer = true;
    node.drop();
    node.link(d.ext);
    expect(await done).toEqual({ accepted: true, result: new Uint8Array() });
    expect(node.ran).toBe(1);
    expect(await r.command("refuse")).toEqual({
      accepted: false,
      code: "refused",
      message: "always",
    });
    await expect(r.command("none")).rejects.toMatchObject({ code: "not_found" });
  });

  test("a command whose stream is reset, code 1, after it committed is sent again and settles with its outcome", async () => {
    const { node, r } = await setup();
    node.resetCommands = 1;
    const coll = unique("c");
    expect(await r.command("put", payload(coll, "a", "1"))).toEqual({
      accepted: true,
      result: new Uint8Array(),
    });
    expect(node.resetCommands).toBe(0);
    expect(node.ran).toBe(1);
    expect(r.pendingCommands()).toEqual([]);
  });

  test("busy is sent again; internal and every other Failure reject", async () => {
    const { node, r } = await setup();
    let busy = 2;
    node.commands.set("busy-twice", () => (busy-- > 0 ? { failure: "busy" } : { accepted: true }));
    node.commands.set("fail", () => ({ failure: "internal" }));
    expect(await r.command("busy-twice")).toEqual({ accepted: true, result: new Uint8Array() });
    expect(busy).toBe(-1);
    const ran = node.ran;
    await expect(r.command("fail")).rejects.toMatchObject({ code: "internal" });
    await new Promise((res) => setTimeout(res, 300));
    expect(node.ran).toBe(ran + 1);
    expect(r.pendingCommands()).toEqual([]);
  });

  test("OutcomeLeavesOutbox: reading an outcome back neither settles nor resends", async () => {
    const { node, r } = await setup();
    node.answer = false;
    const done = r.command("put", payload("c", "a", "1"));
    await expect.poll(() => node.ran).toBe(1);
    const [p] = r.pendingCommands();
    const got = await r.outcome(p!.id);
    expect(got.state).toBe("accepted");
    expect(got.epoch).toEqual(node.outcomeEpoch);
    expect(r.pendingCommands().map((c) => c.id)).toEqual([p!.id]);
    expect(node.ran).toBe(1);
    expect((await r.outcome(newCommandId())).state).toBe("unknown");
    await expect(r.outcome(new Uint8Array(3))).rejects.toBeInstanceOf(RangeError);
    void done.catch(() => {});
    r.close();
  });

  test("CommandResult: an accepted command's result, read back too; none from an older Node; past maxCommandResult it breaks the protocol", async () => {
    const { node, r } = await setup({ limits: { maxCommandResult: 4 } });
    node.commands.set("mint", () => ({ accepted: true, result: text.encode("link") }));
    const id = newCommandId();
    const minted = { accepted: true, result: text.encode("link") };
    expect(
      await r.resume({ id, name: "mint", payload: new Uint8Array(0), sinceMs: Date.now() }),
    ).toEqual(minted);
    const got = await r.outcome(id);
    expect(got.state === "accepted" && got.result).toEqual(text.encode("link"));
    // The test Node's put sets none, as a Node before results: the
    // Remote still sets an empty result, sent and read back.
    const putId = newCommandId();
    const put = { id: putId, name: "put", payload: payload("c", "a", "1"), sinceMs: Date.now() };
    expect(await r.resume(put)).toEqual({ accepted: true, result: new Uint8Array() });
    const back = await r.outcome(putId);
    expect(back.state === "accepted" && back.result).toEqual(new Uint8Array());
    // Values built by hand may omit it.
    const built: CommandOutcome[] = [
      { accepted: true },
      { accepted: true, result: new Uint8Array(1) },
    ];
    const status: OutcomeStatus = {
      state: "accepted",
      epoch: new Uint8Array(16),
      digest: new Uint8Array(32),
    };
    expect(built.length + status.epoch.length).toBe(18);
    node.commands.set("big", () => ({ accepted: true, result: text.encode("links") }));
    const e = await r.command("big").catch((x) => x);
    expect(e).toBeInstanceOf(Uncertain);
    await expect(r.outcome((e as Uncertain).id)).rejects.toBeInstanceOf(InvalidExchange);
    expect(r.pendingCommands()).toEqual([]);
  });

  test("RejectionBounds: a code or message out of bounds breaks the protocol", async () => {
    const { node, r } = await setup();
    const ok = [
      ["a", ""],
      ["z".repeat(64), "m".repeat(256)],
      ["no_room_9", "\u00e9".repeat(128)], // 256 bytes of UTF-8
    ];
    const bad = [
      ["", "m"],
      ["A", "m"],
      ["a-b", "m"],
      ["z".repeat(65), "m"],
      ["no", "m".repeat(257)],
      ["no", "\u00e9".repeat(129)], // 129 characters, 258 bytes
      ["no", "\u{1f600}".repeat(65)], // 130 UTF-16 units, 260 bytes
    ];
    for (const [code, message] of ok) {
      node.commands.set("r", () => ({ accepted: false, code: code!, message: message! }));
      expect(await r.command("r")).toEqual({ accepted: false, code, message });
    }
    for (const [code, message] of bad) {
      node.commands.set("r", () => ({ accepted: false, code: code!, message: message! }));
      const e = await r.command("r").catch((x) => x);
      expect(e, `${code} ${message}`).toBeInstanceOf(Uncertain);
      // Read back, the same rejection breaks the protocol too.
      await expect(r.outcome((e as Uncertain).id)).rejects.toBeInstanceOf(InvalidExchange);
    }
    // A Failure's code is checked alike.
    node.commands.set("f", () => ({ failure: "Not_OK" }));
    await expect(r.command("f")).rejects.toBeInstanceOf(Uncertain);
    node.queries.set("q", async () => ({ failure: "Not_OK" }));
    await expect(r.query("q", new Uint8Array(1))).rejects.toBeInstanceOf(InvalidExchange);
    expect(r.pendingCommands()).toEqual([]);
  });

  test("UncertainAfterEpochChange", async () => {
    const { node, d, r } = await setup();
    node.answer = false;
    const done = r.command("put", payload("c", "a", "1"));
    await expect.poll(() => node.ran).toBe(1);
    node.drop();
    node.outcomeEpoch = new Uint8Array(16).fill(3);
    node.answer = true;
    node.link(d.ext);
    const e = await done.catch((x) => x);
    expect(e).toBeInstanceOf(Uncertain);
    expect(r.pendingCommands()).toEqual([]);
  });

  test("UncertainAfterAge", async () => {
    const node = new TestNode();
    // A window of a second: OutcomeAge less its one-minute margin.
    node.outcomeAgeMs = 61_000;
    node.answer = false;
    const d = await client();
    const r = d.state.node(node.key);
    node.link(d.ext);
    const t = performance.now();
    await expect(r.command("put", payload("c", "a", "1"))).rejects.toBeInstanceOf(Uncertain);
    expect(performance.now() - t).toBeGreaterThanOrEqual(900);
  });

  test("UncertainAfterAbort, AbortBeforeSendWithdraws, UnsentNotUncertain", async () => {
    const { node, r } = await setup();
    node.answer = false;
    const sent = new AbortController();
    const p = r.command("put", payload("c", "a", "1"), { signal: sent.signal });
    await expect.poll(() => node.ran).toBe(1);
    await expect.poll(() => node.unanswered).toBe(1);
    sent.abort(new Error("stop"));
    await expect(p).rejects.toBeInstanceOf(Uncertain);
    // AbortEndsItsStream: the stream it waited on is let go too.
    await expect.poll(() => node.unanswered).toBe(0);
    // With no link, a command is never sent: aborted, it is withdrawn.
    const lone = (await client()).state.node(new TestNode().key);
    const unsent = new AbortController();
    const q = lone.command("put", payload("c", "b", "1"), { signal: unsent.signal });
    expect(lone.pendingCommands()[0]?.epoch).toBeUndefined();
    unsent.abort(new Error("never mind"));
    await expect(q).rejects.toThrow("never mind");
  });

  test("OldUnsentSentOnce: age counts from the first send, however long it waited", async () => {
    const node = new TestNode();
    node.outcomeAgeMs = 61_000;
    const d = await client();
    const r = d.state.node(node.key);
    node.link(d.ext);
    await expect.poll(() => r.state).toBe("connected");
    const old = {
      id: new Uint8Array(16).fill(6),
      name: "put",
      payload: payload(unique("c"), "a", "1"),
      sinceMs: Date.now() - 600_000,
    };
    expect(await r.resume(old)).toEqual({ accepted: true, result: new Uint8Array() });
    expect(node.ran).toBe(1);
    // Queued while unlinked past the window, then sent: answered too.
    node.drop();
    const q = r.command("put", payload(unique("c"), "b", "1"));
    expect(r.pendingCommands()[0]!.epoch).toBeUndefined();
    node.link(d.ext);
    expect(await q).toEqual({ accepted: true, result: new Uint8Array() });
    expect(node.ran).toBe(2);
  });

  test("IndeterminateIsUncertain: a Node that cannot tell whether it committed", async () => {
    const { node, r } = await setup();
    node.commands.set("maybe", () => ({ failure: "indeterminate" }));
    await expect(r.command("maybe")).rejects.toBeInstanceOf(Uncertain);
    expect(r.pendingCommands()).toEqual([]);
    expect(node.ran).toBe(1);
  });

  test("PendingBytesBound, TooManyPending, PendingCommandsAreFullCopies, PayloadCopiedOnAccept", async () => {
    const d = await client({ maxPendingCommands: 2, maxPendingBytes: 1024 });
    const r = d.state.node(new TestNode().key);
    await expect(r.command("put", new Uint8Array(1025))).rejects.toBeInstanceOf(TooManyPending);
    const view = new Uint8Array(1 << 16).subarray(0, 3);
    view.set([1, 2, 3]);
    void r.command("put", view).catch(() => {});
    void r.command("put", Uint8Array.of(4)).catch(() => {});
    await expect(r.command("put")).rejects.toBeInstanceOf(TooManyPending);
    view[0] = 9;
    const pending = r.pendingCommands();
    expect(pending.map((p) => [p.name, [...p.payload]])).toEqual([
      ["put", [1, 2, 3]],
      ["put", [4]],
    ]);
    expect(pending[0]!.id.length).toBe(16);
    pending[0]!.payload[0] = 7;
    expect(r.pendingCommands()[0]!.payload[0]).toBe(1);
    r.close();
  });

  test("ResumeKeepsIdAndAge: a command kept across a restart runs once", async () => {
    const { node, d, r } = await setup();
    node.answer = false;
    const coll = unique("c");
    const first = r.command("put", payload(coll, "a", "1")).catch((e) => e);
    await expect.poll(() => node.ran).toBe(1);
    const kept = r.pendingCommands()[0]!;
    expect(kept.epoch).toEqual(node.outcomeEpoch);
    // The application restarts: its State and Remote are new.
    r.close();
    expect(await first).toBeInstanceOf(Uncertain);
    node.answer = true;
    const again = d.state.node(node.key);
    await expect.poll(() => again.state).toBe("connected");
    expect(await again.resume(kept)).toEqual({ accepted: true, result: new Uint8Array() });
    expect(node.ran).toBe(1);
    await expect(again.resume({ ...kept, id: new Uint8Array(3) })).rejects.toThrow(RangeError);
    // Kept past the window, a resumed command is uncertain at once.
    node.outcomeAgeMs = 61_000;
    node.drop();
    node.link(d.ext);
    await expect.poll(() => again.info()?.outcomeAgeMs).toBe(61_000);
    await expect(
      again.resume({ ...kept, id: new Uint8Array(16).fill(4), sinceMs: Date.now() - 5000 }),
    ).rejects.toBeInstanceOf(Uncertain);
  });
});

describe("queries, blobs and channels", () => {
  test("ask a query, or learn why not; one waits for a link and fails once closed", async () => {
    const { r } = await setup();
    expect(fromText.decode(await r.query("upper", text.encode("ab c")))).toBe("AB C");
    await expect(r.query("upper", new Uint8Array(0))).rejects.toMatchObject({ code: "invalid" });
    await expect(r.query("none", text.encode("x"))).rejects.toMatchObject({ code: "not_found" });
    const node = new TestNode();
    const d = await client();
    const lone = d.state.node(node.key);
    const early = lone.query("upper", text.encode("ab"));
    node.link(d.ext);
    expect(fromText.decode(await early)).toBe("AB");
    const waiting = (await client()).state.node(new TestNode().key);
    const w = waiting.query("upper", text.encode("x"));
    waiting.close();
    await expect(w).rejects.toThrow();
  });

  test("open a channel: messages both ways; one the Node refuses ends with its code", async () => {
    const { r } = await setup();
    const ch = await r.openChannel("echo", text.encode("hello"));
    expect(fromText.decode((await ch.recv())!)).toBe("hello");
    await ch.send(text.encode("one"));
    expect(fromText.decode((await ch.recv())!)).toBe("ONE");
    await ch.close();
    expect(await ch.recv()).toBeNull();
    const refused = await r.openChannel("echo", text.encode("refuse"));
    await expect(refused.recv()).rejects.toMatchObject({ code: "refused" });
    await expect(r.openChannel("nothing", new Uint8Array())).rejects.toBeInstanceOf(Failure);
  });
});

describe("Remotes", () => {
  test("RemotesBounded, NodeRemoteIsShared, RemoteCloseEndsEverything", async () => {
    const d = await client({ maxRemotes: 2 });
    const a = new TestNode();
    const r1 = d.state.node(a.key);
    expect(d.state.node(a.key)).toBe(r1);
    const other = new Uint8Array(32).fill(1);
    const r2: Remote = d.state.node(other);
    expect(() => d.state.node(new Uint8Array(32).fill(2))).toThrow(StateFull);
    const pending = r2.command("put");
    const m = r2.mirror("c");
    r2.close();
    expect(r2.state).toBe("closed");
    await expect(pending).rejects.toBeInstanceOf(Stopped);
    expect(() => r2.mirror("c")).toThrow(Stopped);
    void m;
    d.state.node(new Uint8Array(32).fill(2));
  });

  test("an incompatible Info closes the Remote and releases queued work", async () => {
    const node = new TestNode();
    const d = await client();
    node.frameBound = d.state.settings.frameBound + 1;
    const r = d.state.node(node.key);
    const pending = expect(r.command("put")).rejects.toBeInstanceOf(Stopped);
    const seen: unknown[] = [];
    r.watch((state) => {
      if (state === "closed") seen.push(r.error);
    });
    node.link(d.ext);
    await pending;
    expect(r.error).toBeInstanceOf(InvalidExchange);
    expect(seen).toEqual([r.error]);
    node.frameBound--;
    const replacement = d.state.node(node.key);
    await expect.poll(() => replacement.state).toBe("connected");
  });

  test("a truncated Info retries on the same link", async () => {
    const node = new TestNode();
    const d = await client();
    const r = d.state.node(node.key);
    const serve = vi.spyOn(node, "serve").mockImplementationOnce(async (stream) => {
      await stream.read();
      await stream.write(new Uint8Array([0x80]));
      await stream.closeWrite();
    });
    node.link(d.ext);
    await expect.poll(() => r.state, { timeout: 5000 }).toBe("connected");
    expect(serve).toHaveBeenCalledTimes(2);
  });

  test("a frame bound below the minimum closes the Remote", async () => {
    const node = new TestNode();
    node.frameBound = 65535;
    const d = await client();
    const r = d.state.node(node.key);
    node.link(d.ext);
    await expect.poll(() => r.state).toBe("closed");
    expect(r.error).toBeInstanceOf(InvalidExchange);
  });

  test("invalid Info on a second link leaves the current link usable", async () => {
    const { node, d, r } = await setup();
    const other = new TestNode();
    other.frameBound = 65535;
    other.link(d.ext);
    await expect.poll(() => other.served.length).toBe(1);
    expect(await r.query("upper", text.encode("x"))).toEqual(text.encode("X"));
    expect(node.served.at(-1)?.request).toBe("query");
    expect(r.error).toBeUndefined();
  });

  test("a new adoption cancels the superseded version retry", async () => {
    const d = await client();
    const first = new TestNode();
    first.refuseVersion = true;
    const r = d.state.node(first.key);
    const refused = Promise.withResolvers<void>();
    const connected = Promise.withResolvers<void>();
    const stop = r.watch((state) => {
      if (r.versionFailure()) refused.resolve();
      if (state === "connected") connected.resolve();
    });
    vi.useFakeTimers();
    try {
      first.link(d.ext);
      await refused.promise;
      expect(r.error).toMatchObject({ code: "version" });
      const second = new TestNode();
      second.link({
        connected(link) {
          // Count only the handoff, between the two transports' own timers.
          const before = vi.getTimerCount();
          r.linked(link);
          expect(vi.getTimerCount()).toBe(before - 1);
        },
      });
      await connected.promise;
      expect(r.state).toBe("connected");
      expect(r.error).toBeUndefined();
    } finally {
      stop();
      vi.useRealTimers();
    }
  });

  test("a query obeys the current link's smaller frame bound", async () => {
    const node = new TestNode();
    node.frameBound = 65536;
    const d = await client();
    const remote = d.state.node(node.key);
    node.link(d.ext);
    await expect.poll(() => remote.state).toBe("connected");
    await expect(remote.query("upper", new Uint8Array(65536))).rejects.toThrow(InvalidExchange);
    expect(remote.state).toBe("connected");
  });

  test("a queued query keeps its link's bound during fallback until Info succeeds", async () => {
    const first = new TestNode();
    first.frameBound = 65536;
    first.queries.set("echo", async () => text.encode("ok"));
    const d = await client();
    const r = d.state.node(first.key);
    first.link(d.ext);
    const { link, info } = (await r.nextLink())!;
    expect(info.frameBound).toBe(65536);

    // Hold the only slot after the gate learns a second stream is refused.
    const hold = await link.gate.wait(false);
    (await link.gate.wait(false)).refused();
    const args = new Uint8Array(65536);
    const queued = expect(r.query("echo", args)).rejects.toThrow(InvalidExchange);
    await expect.poll(() => link.gate.waiting).toBe(1);
    const second = new TestNode();
    const drop = second.link(d.ext);
    await expect.poll(() => r.info()?.frameBound).toBe(second.frameBound);
    first.frameBound = 131072;
    drop();
    await expect.poll(() => link.gate.waiting).toBe(2);
    hold.release();
    await queued;
    await expect.poll(() => r.info()?.frameBound).toBe(first.frameBound);
    expect(first.served.map((s) => s.request)).toEqual(["info", "info"]);
    expect(await r.query("echo", args)).toEqual(text.encode("ok"));
  });

  test("a guest reports the incompatible frame bound once and closes", async () => {
    const node = new TestNode();
    node.frameBound = 1_131_867;
    const d = await client();
    const errors: unknown[] = [];
    const remote = d.state.guest(async () => node.guestConn(), {
      onError: (error) => errors.push(error),
    });
    await expect.poll(() => remote.state).toBe("closed");
    expect(remote.error).toBeInstanceOf(InvalidExchange);
    expect(errors).toEqual([remote.error]);
  });

  test("closing the State closes its Remotes", async () => {
    const { d, r } = await setup();
    const p = r.command("refuse");
    await d.state.close();
    expect(r.state).toBe("closed");
    await p.catch(() => {});
    expect(() => d.state.node(new Uint8Array(32))).toThrow(Stopped);
  });
});

describe("a Remote's state", () => {
  test("watch tells the state now and each change, closed last", async () => {
    const node = new TestNode();
    const d = await client();
    const r = d.state.node(node.key);
    const seen: string[] = [];
    const stop = r.watch((s) => seen.push(s));
    expect(seen).toEqual(["waiting"]);
    node.link(d.ext);
    await expect.poll(() => seen.at(-1)).toBe("connected");
    node.drop();
    await expect.poll(() => seen.at(-1)).toBe("waiting");
    const other: string[] = [];
    r.watch(() => {
      throw new Error("a watcher failed");
    });
    r.watch((s) => other.push(s));
    r.close();
    expect(seen).toEqual(["waiting", "connected", "waiting", "closed"]);
    expect(other).toEqual(["waiting", "closed"]);
    stop();
  });

  test("at most 64 watch a Remote", async () => {
    const node = new TestNode();
    const d = await client();
    const r = d.state.node(node.key);
    const stops = Array.from({ length: 64 }, () => r.watch(() => {}));
    expect(() => r.watch(() => {})).toThrow(RangeError);
    stops[0]!();
    expect(r.watch(() => {})).toBeTypeOf("function");
  });
});

describe("a guest Remote", () => {
  test("dials again once its connection is overdue, leaving that one to its streams", async () => {
    const node = new TestNode();
    const d = await client();
    const conns: ReturnType<TestNode["guestConn"]>[] = [];
    const r = d.state.guest(async () => {
      const c = node.guestConn();
      conns.push(c);
      return c;
    });
    await expect.poll(() => r.state).toBe("connected");
    conns[0]!.goesOverdue();
    await expect.poll(() => conns.length).toBe(2);
    await expect.poll(() => r.state).toBe("connected");
    expect(conns[1]!.overdue).toBe(false);
    r.close();
  });

  test("tells each failed attempt, and wake tries again at once", async () => {
    const node = new TestNode();
    const d = await client();
    const errors: unknown[] = [];
    let attempts = 0;
    const r = d.state.guest(
      async () => {
        attempts++;
        if (attempts < 3) throw new KeywireError("unreachable", `attempt ${attempts}`);
        return node.guestConn();
      },
      // A long wait: only wake ends it in time.
      { backoff: { minMs: 60_000, maxMs: 60_000 }, onError: (e) => errors.push(e) },
    );
    await expect.poll(() => errors.length).toBe(1);
    r.wake();
    await expect.poll(() => errors.length).toBe(2);
    r.wake();
    await expect.poll(() => r.state).toBe("connected");
    expect(attempts).toBe(3);
    expect(r.error).toBeUndefined();
    r.close();
  });

  test("closes itself once the share ended", async () => {
    const d = await client();
    const seen: string[] = [];
    const ended = new KeywireError("share-ended");
    let attempts = 0;
    const r = d.state.guest(async () => {
      attempts++;
      throw ended;
    });
    r.watch((s) => seen.push(s));
    await expect.poll(() => r.state).toBe("closed");
    expect(r.error).toBe(ended);
    expect(seen).toEqual(["waiting", "closed"]);
    expect(attempts).toBe(1);
  });

  test("an onError that closes it ends the attempts", async () => {
    const d = await client();
    let attempts = 0;
    const r: Remote = d.state.guest(
      async () => {
        attempts++;
        throw new KeywireError("refused");
      },
      { backoff: { minMs: 1, maxMs: 1 }, onError: () => r.close() },
    );
    await expect.poll(() => r.state).toBe("closed");
    await new Promise((res) => setTimeout(res, 20));
    expect(attempts).toBe(1);
    expect(r.error).toBeUndefined();
  });

  test("takes only a function for onError", async () => {
    const d = await client();
    expect(() =>
      d.state.guest(async () => Promise.reject(new Error("x")), {
        onError: 1 as unknown as () => void,
      }),
    ).toThrow(TypeError);
  });
});

describe("watching the outbox", () => {
  test("tells each change: submitted, given its epoch, settled", async () => {
    const node = new TestNode();
    const d = await client();
    const r = d.state.node(node.key);
    const seen: { n: number; epoch: boolean }[] = [];
    r.watchPending((p) => {
      seen.push({ n: p.length, epoch: p.some((c) => c.epoch !== undefined) });
    });
    expect(seen).toEqual([{ n: 0, epoch: false }]);
    // With no link, it waits unsent, with no epoch.
    const done = r.command("put", payload(unique("c"), "a", "1"));
    await expect.poll(() => seen.length).toBe(2);
    expect(seen[1]).toEqual({ n: 1, epoch: false });
    node.link(d.ext);
    expect(await done).toEqual({ accepted: true, result: new Uint8Array() });
    expect(seen.slice(2)).toEqual([
      { n: 1, epoch: true },
      { n: 0, epoch: false },
    ]);
  });

  test("a command is first sent only once the watchers kept its epoch", async () => {
    const { node, r } = await setup();
    const saved = Promise.withResolvers<void>();
    let kept: PendingCommand[] = [];
    r.watchPending(async (p) => {
      if (p.some((c) => c.epoch)) {
        await saved.promise;
        kept = p;
      }
    });
    const done = r.command("put", payload(unique("c"), "a", "1"));
    await new Promise((res) => setTimeout(res, 50));
    expect(node.ran).toBe(0);
    saved.resolve();
    expect(await done).toEqual({ accepted: true, result: new Uint8Array() });
    expect(node.ran).toBe(1);
    expect(kept[0]?.epoch).toEqual(node.outcomeEpoch);
  });

  test("a watcher that throws or rejects holds nothing up", async () => {
    const { node, r } = await setup();
    r.watchPending(() => {
      throw new Error("a watcher failed");
    });
    r.watchPending(async () => Promise.reject(new Error("a save failed")));
    expect(await r.command("put", payload(unique("c"), "a", "1"))).toEqual({
      accepted: true,
      result: new Uint8Array(),
    });
    expect(node.ran).toBe(1);
  });

  test("an abort while the watchers keep it withdraws a command never sent", async () => {
    const { node, r } = await setup();
    r.watchPending(() => new Promise<void>(() => {}));
    const ctl = new AbortController();
    const done = r.command("put", payload(unique("c"), "a", "1"), { signal: ctl.signal });
    await new Promise((res) => setTimeout(res, 20));
    ctl.abort(new Error("never mind"));
    await expect(done).rejects.toThrow("never mind");
    expect(node.ran).toBe(0);
  });

  test("at most 16 watch an outbox", async () => {
    const { r } = await setup();
    for (let i = 0; i < 16; i++) r.watchPending(() => {});
    expect(() => r.watchPending(() => {})).toThrow(RangeError);
  });
});

test("a watcher closing the Remote as it connects leaves closed last, and nothing restarts", async () => {
  const node = new TestNode();
  const d = await client();
  const r = d.state.node(node.key);
  const seen: string[] = [];
  r.watch((s) => {
    if (s === "connected") r.close();
  });
  r.watch((s) => seen.push(s));
  node.link(d.ext);
  await expect.poll(() => r.state).toBe("closed");
  await new Promise((res) => setTimeout(res, 20));
  expect(seen).toEqual(["waiting", "closed"]);
  await expect(r.command("put", payload("c", "a", "1"))).rejects.toBeInstanceOf(Stopped);
  expect(node.ran).toBe(0);
});

describe("watching the outbox, under change", () => {
  test("a new link waits for the watchers as the first did", async () => {
    const { node, d, r } = await setup();
    const saved = Promise.withResolvers<void>();
    r.watchPending(async (p) => {
      if (p.some((c) => c.epoch)) await saved.promise;
    });
    const done = r.command("put", payload(unique("c"), "a", "1"));
    await new Promise((res) => setTimeout(res, 20));
    // The link is replaced, then again, while the save is pending.
    node.drop();
    node.link(d.ext);
    await expect.poll(() => r.state).toBe("connected");
    node.drop();
    node.link(d.ext);
    await expect.poll(() => r.state).toBe("connected");
    await new Promise((res) => setTimeout(res, 50));
    expect(node.ran).toBe(0);
    saved.resolve();
    expect(await done).toEqual({ accepted: true, result: new Uint8Array() });
    expect(node.ran).toBe(1);
  });

  test("a command its watchers kept while unlinked goes on the next link", async () => {
    const { node, d, r } = await setup();
    const saved = Promise.withResolvers<void>();
    r.watchPending(async (p) => {
      if (p.some((c) => c.epoch)) await saved.promise;
    });
    const done = r.command("put", payload(unique("c"), "a", "1"));
    await new Promise((res) => setTimeout(res, 20));
    // The save ends while there is no link: nothing can send it then.
    node.drop();
    await expect.poll(() => r.state).toBe("waiting");
    saved.resolve();
    await new Promise((res) => setTimeout(res, 20));
    node.link(d.ext);
    expect(await done).toEqual({ accepted: true, result: new Uint8Array() });
    expect(node.ran).toBe(1);
  });

  test("a command submitted while the link is overdue goes once it is usable again", async () => {
    const node = new TestNode();
    const d = await client();
    const r = d.state.node(node.key);
    // The link as a Client's connection would be: overdue while silent,
    // usable again once the peer is heard, the same link throughout.
    let overdue = false;
    const links = new Map<ExtensionLink, ExtensionLink>();
    node.link({
      connected: (l) => {
        const o = { ...l, overdue: () => overdue };
        links.set(l, o);
        d.ext.connected?.(o);
      },
      ended: (l) => d.ext.ended?.(links.get(l)!),
    });
    await expect.poll(() => r.state).toBe("connected");
    overdue = true;
    const done = r.command("put", payload(unique("c"), "a", "1"));
    await new Promise((res) => setTimeout(res, 50));
    expect(node.ran).toBe(0);
    overdue = false;
    expect(await done).toEqual({ accepted: true, result: new Uint8Array() });
    expect(node.ran).toBe(1);
  });

  test("a stalled watcher is told once at a time, the changes since in one call, in order", async () => {
    const { node, r } = await setup();
    node.answer = false;
    let running = 0;
    let most = 0;
    const calls: number[] = [];
    let release = Promise.withResolvers<void>();
    r.watchPending(async (p) => {
      running++;
      most = Math.max(most, running);
      calls.push(p.length);
      await release.promise;
      running--;
    });
    const ctl = new AbortController();
    const cmds = Array.from({ length: 20 }, (_, i) =>
      r
        .command("put", payload(unique("c"), String(i), "1"), { signal: ctl.signal })
        .catch(() => {}),
    );
    await new Promise((res) => setTimeout(res, 20));
    // The first call (0 pending) is still running: none other began.
    expect(calls).toEqual([0]);
    release.resolve();
    release = Promise.withResolvers<void>();
    release.resolve();
    await expect.poll(() => calls.at(-1)).toBe(20);
    expect(most).toBe(1);
    expect(calls.length).toBeLessThanOrEqual(3);
    ctl.abort();
    await Promise.all(cmds);
  });

  test("a command resumed with its epoch while connected is told before it settles", async () => {
    const { node, r } = await setup();
    node.answer = false;
    const first = r.command("put", payload(unique("c"), "a", "1"));
    await expect.poll(() => node.ran).toBe(1);
    const [kept] = r.pendingCommands();
    r.withdraw(kept!.id);
    await first.catch(() => {});
    const seen: string[][] = [];
    r.watchPending((p) => {
      seen.push(p.map((c) => (c.epoch ? "epoch" : "none")));
    });
    void r.resume(kept!).catch(() => {});
    await expect.poll(() => seen.at(-1)).toEqual(["epoch"]);
    r.close();
  });
});

test("a watcher launching again from within its call finds the command held", async () => {
  const node = new TestNode();
  const d = await client();
  const r = d.state.node(node.key);
  const done = r.command("put", payload(unique("c"), "a", "1"));
  const saved = Promise.withResolvers<void>();
  let again = true;
  const outbox = r.outbox;
  r.watchPending((p) => {
    if (!p.some((c) => c.epoch)) return;
    if (again) {
      again = false;
      // A start from within the call, as a new link would make.
      const c = (outbox as unknown as { current: () => { link: never; info: never } }).current();
      outbox.start(c.link, c.info);
    }
    return saved.promise;
  });
  node.link(d.ext);
  await expect.poll(() => r.state).toBe("connected");
  await new Promise((res) => setTimeout(res, 50));
  expect(node.ran).toBe(0);
  saved.resolve();
  expect(await done).toEqual({ accepted: true, result: new Uint8Array() });
});

test("a watcher unwatched while its call runs still counts against the bound", async () => {
  const { r } = await setup();
  const gate = Promise.withResolvers<void>();
  for (let i = 0; i < 16; i++) r.watchPending(() => gate.promise)();
  expect(() => r.watchPending(() => {})).toThrow(RangeError);
  gate.resolve();
  await new Promise((res) => setTimeout(res, 0));
  expect(r.watchPending(() => {})).toBeTypeOf("function");
});

// --- blobs (spec/state.md, 2.9)

const CHUNK = 1 << 16;
const blobOf = (n: number, seed = 0) => new Uint8Array(n).map((_, i) => (i * 7 + seed) % 251);

// blobSetup is setup with chunks of CHUNK on both ends.
async function blobSetup(opts: Partial<StateOptions> = {}) {
  const got = await setup({ ...opts, limits: { chunkSize: CHUNK, ...opts.limits } });
  got.node.chunkSize = CHUNK;
  return got;
}

// drain reads a blob's stream whole, keeping each chunk.
async function drain(b: BlobRead): Promise<{ data: Uint8Array; chunks: Uint8Array[] }> {
  const chunks: Uint8Array[] = [];
  const reader = b.stream.getReader();
  for (;;) {
    const r = await reader.read();
    if (r.done) break;
    chunks.push(r.value);
  }
  const data = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
  let at = 0;
  for (const c of chunks) {
    data.set(c, at);
    at += c.length;
  }
  return { data, chunks };
}

// streamSource is a BlobStreamSource of data, giving it in pieces, that
// counts where it is opened; changeAfter, if set, changes its bytes from
// that open on.
function streamSource(
  data: Uint8Array,
  changeAfter?: number,
): BlobStreamSource & { opens: number[] } {
  const opens: number[] = [];
  return {
    size: data.length,
    opens,
    open(offset: number) {
      opens.push(offset);
      const bytes =
        changeAfter !== undefined && opens.length > changeAfter ? data.map((b) => b ^ 1) : data;
      let at = offset;
      return new ReadableStream<Uint8Array>({
        pull(c) {
          if (at >= bytes.length) return c.close();
          const n = Math.min(10_000, bytes.length - at);
          c.enqueue(bytes.slice(at, at + n));
          at += n;
        },
      });
    },
  };
}

describe("blobs", () => {
  test("read and write blobs of several chunks, one and none; each stream chunk a blob chunk", async () => {
    const { node, r } = await blobSetup();
    const data = blobOf(3 * CHUNK + 100);
    const name = await r.writeBlob("kept/", new Blob([data]));
    const read = await r.readBlob(name);
    const { hashes, digest } = await hashList(data, CHUNK);
    expect(read.size).toBe(data.length);
    expect(read.digest).toEqual(digest);
    expect(hashes.length).toBe(4 * 32);
    const got = await drain(read);
    expect(got.data).toEqual(data);
    expect(got.chunks.map((c) => c.length)).toEqual([CHUNK, CHUNK, CHUNK, 100]);
    await expect(r.readBlob(name, { maxSize: data.length - 1 })).rejects.toMatchObject({
      code: "too_large",
    });
    const empty = await r.writeBlob("kept/", new Blob([]));
    const e = await r.readBlob(empty);
    expect(e.size).toBe(0);
    expect(e.digest).toEqual(
      new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(0))),
    );
    expect((await drain(e)).chunks).toEqual([]);
    await expect(r.writeBlob("none/", new Blob([data]))).rejects.toMatchObject({
      code: "forbidden",
    });
    await expect(
      r.writeBlob("kept/", new Blob([new Uint8Array((1 << 20) + 1)])),
    ).rejects.toMatchObject({
      code: "too_large",
    });
    await expect(r.readBlob("absent")).rejects.toMatchObject({ code: "not_found" });
    node.blobs.set("three", Uint8Array.of(1, 2, 3));
    expect((await drain(await r.readBlob("three"))).data).toEqual(Uint8Array.of(1, 2, 3));
    // A variant reaches the Node as given; one past MAX_VARIANT is never sent.
    expect((await drain(await r.readBlob("three", { variant: Uint8Array.of(9) }))).data).toEqual(
      Uint8Array.of(1, 2, 3, 9),
    );
    const full = new Uint8Array(MAX_VARIANT).fill(7);
    expect((await r.readBlob("three", { variant: full })).size).toBe(3 + MAX_VARIANT);
    await expect(r.readBlob("three", { variant: new Uint8Array(MAX_VARIANT + 1) })).rejects.toThrow(
      RangeError,
    );
    await expect(r.writeBlob("kept/", data as unknown as Blob)).rejects.toThrow(TypeError);
  });

  test("WriteFromBlobAndStreamSource: a Blob and a stream source write the same blob", async () => {
    const { r } = await blobSetup();
    const data = blobOf(2 * CHUNK + 5);
    const src = streamSource(data);
    const a = await r.writeBlob("kept/", new Blob([data]));
    const b = await r.writeBlob("kept/", src);
    expect(b).toBe(a);
    // Hashed from 0, then sent from 0: the sink held nothing.
    expect(src.opens).toEqual([0, 0]);
  });

  test("ChunkSizeMismatchRefused: another chunk size is refused before any byte", async () => {
    const { node, r } = await setup();
    node.chunkSize = CHUNK;
    node.blobs.set("x", blobOf(10));
    await expect(r.readBlob("x")).rejects.toMatchObject({ code: "chunk_size" });
    await expect(r.writeBlob("kept/", new Blob([blobOf(10)]))).rejects.toMatchObject({
      code: "chunk_size",
    });
  });

  test("ReadResumesAfterCut: a read cut off goes on over the next link, and from an offset", async () => {
    const { node, d, r } = await blobSetup();
    const data = blobOf(6 * CHUNK + 11);
    node.blobs.set("x", data);
    node.cutAfter = 2;
    // Linked again as soon as the cut is seen.
    let relinked = false;
    const stop = r.watch((st) => {
      if (st === "waiting" && !relinked) {
        relinked = true;
        node.link(d.ext);
      }
    });
    const read = await r.readBlob("x");
    const got = await drain(read);
    stop();
    expect(relinked).toBe(true);
    expect(got.data).toEqual(data);
    expect(got.chunks.length).toBe(7);
    // Resumed by the application: from a chunk boundary of the same blob.
    const rest = await r.readBlob("x", { from: { offset: 4 * CHUNK, digest: read.digest } });
    expect(rest.from).toBe(4 * CHUNK);
    expect((await drain(rest)).data).toEqual(data.subarray(4 * CHUNK));
  });

  test("ReadResumeOfChangedBlobRefused", async () => {
    const { node, r } = await blobSetup();
    node.blobs.set("x", blobOf(3 * CHUNK));
    const first = await r.readBlob("x");
    await first.stream.cancel();
    node.blobs.set("x", blobOf(3 * CHUNK, 1));
    await expect(
      r.readBlob("x", { from: { offset: CHUNK, digest: first.digest } }),
    ).rejects.toMatchObject({ code: "changed" });
  });

  test("WriteResumesAfterCut: a write cut off resumes over the next link from what the sink holds", async () => {
    const { node, d, r } = await blobSetup();
    const data = blobOf(5 * CHUNK + 3);
    const src = streamSource(data);
    node.cutAfter = 2;
    const writing = r.writeBlob("kept/", src);
    await expect.poll(() => r.state).toBe("waiting");
    node.link(d.ext);
    const name = await writing;
    expect(node.blobs.get(name)).toEqual(data);
    // Every chunk taken once; hashed once, then sent from 0 and from 2.
    expect(node.chunksTaken).toBe(6);
    expect(src.opens).toEqual([0, 0, 2 * CHUNK]);
  });

  test("CorruptChunkRefused: a chunk not its hash errors the stream; those before it came", async () => {
    const { node, r } = await blobSetup();
    const data = blobOf(3 * CHUNK);
    node.blobs.set("x", data);
    node.blobHook = async (c, blob) => {
      const { hashes, digest } = await hashList(blob, CHUNK);
      await c.send({ case: "blobHead", value: { size: BigInt(blob.length), digest } });
      await c.send({ case: "blobHashes", value: { hashes } });
      await c.send({ case: "blob", value: { data: blob.subarray(0, CHUNK) } });
      const bad = blob.slice(CHUNK, 2 * CHUNK);
      bad[9]! ^= 1;
      await c.send({ case: "blob", value: { data: bad } });
    };
    const read = await r.readBlob("x");
    const reader = read.stream.getReader();
    expect((await reader.read()).value).toEqual(data.subarray(0, CHUNK));
    await expect(reader.read()).rejects.toMatchObject({ code: "corrupt" });
  });

  test("a source that changes after it was hashed fails changed, its changed chunk unsent", async () => {
    const { node, r } = await blobSetup();
    const src = streamSource(blobOf(3 * CHUNK), 1);
    await expect(r.writeBlob("kept/", src)).rejects.toMatchObject({ code: "changed" });
    expect(node.chunksTaken).toBe(0);
  });

  test("DigestMismatchAtCommitRefused: a hash list not the digest is refused before any chunk", async () => {
    const { node, r } = await blobSetup();
    node.blobs.set("x", blobOf(2 * CHUNK));
    node.blobHook = async (c, blob) => {
      const { hashes, digest } = await hashList(blob, CHUNK);
      hashes[40]! ^= 1;
      await c.send({ case: "blobHead", value: { size: BigInt(blob.length), digest } });
      await c.send({ case: "blobHashes", value: { hashes } });
      await c.send({ case: "blob", value: { data: blob.subarray(0, CHUNK) } });
    };
    await expect(r.readBlob("x")).rejects.toMatchObject({ code: "digest" });
  });

  test("HashListOverBoundRefusedBeforeAllocation: a head past the bound, a page past the list", async () => {
    const { node, r } = await blobSetup();
    node.blobs.set("x", blobOf(10));
    const digest = new Uint8Array(32);
    node.blobHook = async (c) => {
      await c.send({ case: "blobHead", value: { size: 1n << 40n, digest } });
    };
    await expect(r.readBlob("x")).rejects.toMatchObject({ code: "too_large" });
    node.blobHook = async (c) => {
      await c.send({ case: "blobHead", value: { size: 10n * BigInt(CHUNK), digest } });
    };
    await expect(r.readBlob("x", { maxSize: CHUNK })).rejects.toMatchObject({ code: "too_large" });
    for (const hashes of [new Uint8Array(32 * 3), new Uint8Array(33), new Uint8Array(32 * 1025)]) {
      node.blobHook = async (c) => {
        await c.send({ case: "blobHead", value: { size: BigInt(2 * CHUNK), digest } });
        await c.send({ case: "blobHashes", value: { hashes } });
      };
      await expect(r.readBlob("x")).rejects.toBeInstanceOf(InvalidExchange);
    }
  });

  test("ReadersAndWritersSlotted: reads past maxReading wait, past maxWaitingReads fail busy", async () => {
    const { node, r } = await blobSetup({ maxReading: 1, maxWaitingReads: 1 });
    node.blobs.set("x", blobOf(8 * CHUNK));
    const first = await r.readBlob("x");
    const second = r.readBlob("x");
    await expect(r.readBlob("x")).rejects.toMatchObject({ code: "busy" });
    let started = false;
    void second.then(() => {
      started = true;
    });
    await new Promise((res) => setTimeout(res, 50));
    expect(started).toBe(false);
    await first.stream.cancel();
    expect((await drain(await second)).data.length).toBe(8 * CHUNK);
  });

  test("ReadStreamIsPulled: an unread stream holds the slot and stops reading", async () => {
    const { node, r } = await blobSetup({ maxReading: 1 });
    node.blobs.set("x", blobOf(64 * CHUNK));
    let pages = 0;
    node.blobHook = async (c, blob) => {
      const { hashes, digest } = await hashList(blob, CHUNK);
      await c.send({ case: "blobHead", value: { size: BigInt(blob.length), digest } });
      await c.send({ case: "blobHashes", value: { hashes } });
      for (let at = 0; at < blob.length; at += CHUNK) {
        await c.send({ case: "blob", value: { data: blob.subarray(at, at + CHUNK) } });
        pages++;
      }
      await c.stream.closeWrite();
    };
    const read = await r.readBlob("x");
    await new Promise((res) => setTimeout(res, 100));
    // Flow control holds the Node back: far from all 64 chunks went.
    expect(pages).toBeLessThan(32);
    expect((await drain(read)).data.length).toBe(64 * CHUNK);
    expect(pages).toBe(64);
  });

  test("VersionKeepsRemoteOpen: a Node of another version is told, retried, and followed once it speaks ours", async () => {
    const node = new TestNode();
    node.refuseVersion = true;
    const d = await client();
    const r = d.state.node(node.key);
    node.link(d.ext);
    await expect.poll(() => (r.error as Failure | undefined)?.code).toBe("version");
    expect((r.error as Failure).supported).toEqual([2]);
    expect(r.state).toBe("waiting");
    await expect(r.query("upper", text.encode("x"))).rejects.toMatchObject({ code: "version" });
    node.refuseVersion = false;
    await expect.poll(() => r.state, { timeout: 5000 }).toBe("connected");
    expect(r.error).toBeUndefined();
    // A guest Remote hands it to onError and dials again on its backoff.
    const g = new TestNode();
    g.refuseVersion = true;
    const errors: unknown[] = [];
    const gr = d.state.guest(async () => g.guestConn(), {
      backoff: { minMs: 10, maxMs: 20 },
      onError: (e) => errors.push(e),
    });
    await expect.poll(() => errors.length).toBeGreaterThan(1);
    expect(errors[0]).toMatchObject({ code: "version", supported: [2] });
    expect(gr.state).toBe("waiting");
    g.refuseVersion = false;
    await expect.poll(() => gr.state).toBe("connected");
    expect(gr.error).toBeUndefined();
    gr.close();
  });
});

describe("blobs in bounded memory", () => {
  // Node only: it reads the process's memory.
  const node = typeof process !== "undefined" && typeof process.memoryUsage === "function";
  test.runIf(node)(
    "MemoryBoundedOnLargeBlob: a blob far past the bound is read and written in bounded memory",
    async () => {
      const size = 256 << 20;
      const chunk = 1 << 20;
      const gen = (at: number, n: number) => new Uint8Array(n).map((_, i) => (at + i) % 251);
      const { node: n, r } = await setup({ limits: { chunkSize: chunk } });
      n.chunkSize = chunk;
      n.sinkMax = size;
      n.discard = true;
      const hashes = new Uint8Array(32 * (size / chunk));
      for (let i = 0; i < size / chunk; i++)
        hashes.set(
          new Uint8Array(await crypto.subtle.digest("SHA-256", gen(i * chunk, chunk))),
          32 * i,
        );
      const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", hashes));
      n.blobs.set("big", new Uint8Array(0));
      n.blobHook = async (c) => {
        await c.send({ case: "blobHead", value: { size: BigInt(size), digest } });
        for (let i = 0; i < hashes.length; i += 32 * 1024)
          await c.send({
            case: "blobHashes",
            value: { hashes: hashes.subarray(i, i + 32 * 1024) },
          });
        for (let at = 0; at < size; at += chunk) {
          const data = gen(at, chunk);
          for (let p = 0; p < chunk; p += 1 << 18)
            await c.send({ case: "blob", value: { data: data.subarray(p, p + (1 << 18)) } });
        }
        await c.stream.closeWrite();
      };
      const used = () => process.memoryUsage().arrayBuffers;
      const base = used();
      let peak = 0;
      const sampler = setInterval(() => {
        peak = Math.max(peak, used() - base);
      }, 5);
      try {
        const read = await r.readBlob("big", { maxSize: size });
        let got = 0;
        const reader = read.stream.getReader();
        for (;;) {
          const x = await reader.read();
          if (x.done) break;
          got += x.value.length;
          peak = Math.max(peak, used() - base);
        }
        expect(got).toBe(size);
        const src: BlobStreamSource = {
          size,
          open(offset) {
            let at = offset;
            return new ReadableStream<Uint8Array>({
              pull(c) {
                if (at >= size) return c.close();
                c.enqueue(gen(at, chunk));
                at += chunk;
              },
            });
          },
        };
        expect(await r.writeBlob("kept/", src)).toMatch(/^kept\//);
      } finally {
        clearInterval(sampler);
      }
      // Far below the blob: a few chunks and a hash list, and garbage not
      // yet collected.
      expect(peak).toBeLessThan(96 << 20);
    },
    120_000,
  );
});

describe("blobs, review regressions", () => {
  test("a read resumed before its first chunk sends its digest, and refuses another blob", async () => {
    const { node, d, r } = await blobSetup();
    const a = blobOf(3 * CHUNK);
    node.blobs.set("x", a);
    // The first attempt sends the head and hash list of a, then the link
    // is lost before any chunk.
    const cut = Promise.withResolvers<void>();
    node.blobHook = async (c, blob) => {
      const { hashes, digest } = await hashList(blob, CHUNK);
      await c.send({ case: "blobHead", value: { size: BigInt(blob.length), digest } });
      await c.send({ case: "blobHashes", value: { hashes } });
      await cut.promise;
      node.drop();
    };
    const read = await r.readBlob("x");
    // Meanwhile the blob is replaced; the next link serves it plainly.
    node.blobs.set("x", blobOf(3 * CHUNK, 1));
    node.blobHook = undefined;
    let relinked = false;
    const stop = r.watch((st) => {
      if (st === "waiting" && !relinked) {
        relinked = true;
        node.link(d.ext);
      }
    });
    cut.resolve();
    await expect(drain(read)).rejects.toMatchObject({ code: "changed" });
    stop();
    expect(relinked).toBe(true);
  });

  test("closing the Remote ends a read waiting for its consumer", async () => {
    const { node, r } = await blobSetup({ maxReading: 1 });
    node.blobs.set("x", blobOf(16 * CHUNK));
    const read = await r.readBlob("x");
    // Unread: one chunk queued, the read waiting for demand.
    await new Promise((res) => setTimeout(res, 50));
    r.close();
    await expect(read.stream.getReader().read()).rejects.toBeInstanceOf(Stopped);
  });

  test("closing the Remote ends a write still hashing its source; it never starts an upload", async () => {
    const { node, r } = await blobSetup();
    const data = blobOf(4 * CHUNK);
    const gate = Promise.withResolvers<void>();
    let opens = 0;
    const src: BlobStreamSource = {
      size: data.length,
      open(offset) {
        opens++;
        let at = offset;
        return new ReadableStream<Uint8Array>({
          async pull(c) {
            await gate.promise;
            if (at >= data.length) return c.close();
            c.enqueue(data.slice(at, at + CHUNK));
            at += CHUNK;
          },
        });
      },
    };
    const writing = r.writeBlob("kept/", src);
    await expect.poll(() => opens).toBe(1);
    r.close();
    gate.resolve();
    await expect(writing).rejects.toBeInstanceOf(Stopped);
    await new Promise((res) => setTimeout(res, 50));
    expect(node.writeRequests).toBe(0);
  });

  test("a stream source's piece is copied: a small view of a large buffer is not kept", async () => {
    const { node, r } = await blobSetup();
    const data = blobOf(4 * CHUNK + 7);
    const piece = Math.floor(CHUNK * 0.6);
    // Each piece is a view into a buffer of its own, far larger than the
    // piece, which is taken away (detached) a task after the piece is
    // given: a piece only partly used when its chunk is full survives that
    // only as a copy.
    const source: BlobStreamSource = {
      size: data.length,
      open(offset) {
        let at = offset;
        return new ReadableStream<Uint8Array>(
          {
            pull(c) {
              if (at >= data.length) return c.close();
              const n = Math.min(piece, data.length - at);
              const big = new ArrayBuffer(8 * CHUNK);
              const view = new Uint8Array(big, CHUNK, n);
              view.set(data.subarray(at, at + n));
              c.enqueue(view);
              setTimeout(() => structuredClone(big, { transfer: [big] }), 0);
              at += n;
            },
          },
          { highWaterMark: 0 },
        );
      },
    };
    expect(node.blobs.get(await r.writeBlob("kept/", source))).toEqual(data);
  });

  test.runIf(typeof Buffer !== "undefined")(
    "a stream source's Buffer piece is copied too, though Buffer's slice is a view",
    async () => {
      const { node, r } = await blobSetup();
      const data = blobOf(4 * CHUNK + 7);
      const piece = Math.floor(CHUNK * 0.6);
      const source: BlobStreamSource = {
        size: data.length,
        open(offset) {
          let at = offset;
          return new ReadableStream<Uint8Array>(
            {
              pull(c) {
                if (at >= data.length) return c.close();
                const n = Math.min(piece, data.length - at);
                const big = Buffer.alloc(8 * CHUNK);
                big.set(data.subarray(at, at + n), CHUNK);
                c.enqueue(big.subarray(CHUNK, CHUNK + n));
                // The source reuses its buffer once the piece is given.
                setTimeout(() => big.fill(0), 0);
                at += n;
              },
            },
            { highWaterMark: 0 },
          );
        },
      };
      expect(node.blobs.get(await r.writeBlob("kept/", source))).toEqual(data);
    },
  );

  test("a stream source's pieces are at most a chunk: one holding the whole blob is refused", async () => {
    const { node, r } = await blobSetup();
    const data = blobOf(8 * CHUNK);
    const whole: BlobStreamSource = {
      size: data.length,
      open(offset) {
        return new ReadableStream<Uint8Array>({
          start(c) {
            c.enqueue(data.slice(offset));
            c.close();
          },
        });
      },
    };
    await expect(r.writeBlob("kept/", whole)).rejects.toThrow(RangeError);
    expect(node.writeRequests).toBe(0);
    // Pieces of exactly a chunk, and of less, are taken.
    const exact: BlobStreamSource = {
      size: data.length,
      open(offset) {
        let at = offset;
        return new ReadableStream<Uint8Array>({
          pull(c) {
            if (at >= data.length) return c.close();
            c.enqueue(data.slice(at, at + CHUNK));
            at += CHUNK;
          },
        });
      },
    };
    expect(node.blobs.get(await r.writeBlob("kept/", exact))).toEqual(data);
  });

  test("sizes are safe integers within maxBlob before any arithmetic", async () => {
    const { node, r } = await blobSetup();
    const huge = (size: number): BlobStreamSource => ({
      size,
      open: () => new ReadableStream<Uint8Array>(),
    });
    await expect(r.writeBlob("kept/", huge(2 ** 64))).rejects.toThrow(TypeError);
    await expect(r.writeBlob("kept/", huge(Number.MAX_SAFE_INTEGER))).rejects.toMatchObject({
      code: "too_large",
    });
    node.blobs.set("x", blobOf(10));
    node.blobHook = async (c) => {
      await c.send({
        case: "blobHead",
        value: { size: 2n ** 64n - 1n, digest: new Uint8Array(32) },
      });
    };
    await expect(r.readBlob("x")).rejects.toMatchObject({ code: "too_large" });
    expect(node.writeRequests).toBe(0);
  });
});

describe("a Node that takes few streams on a link", () => {
  test("a command goes through at once while mirrors hold every place", async () => {
    const { node, r } = await setup();
    node.serveAtMost = 4;
    const colls = [0, 1, 2, 3].map(() => unique("coll"));
    const mirrors = colls.map((c) => r.mirror(c));
    await expect.poll(() => mirrors.every((m) => m.synced)).toBe(true);
    // Unanswered past RETRY_MS, it would be waiting on a retry timer.
    const answered = await Promise.race([
      r.command("put", payload(colls[0]!, "a", "1")),
      new Promise((res) => setTimeout(() => res("late"), 800)),
    ]);
    expect(answered).toEqual({ accepted: true, result: new Uint8Array() });
    // The mirror that gave its place up starts again and catches up.
    await expect.poll(() => text1(mirrors[0]!.get("a"))).toBe("1");
    await expect.poll(() => mirrors.every((m) => m.synced)).toBe(true);
  });

  test("mirrors past the bound wait for a place rather than retry", async () => {
    const { node, r } = await setup();
    node.serveAtMost = 4;
    const mirrors = Array.from({ length: 10 }, () => r.mirror(unique("coll")));
    await expect.poll(() => mirrors.filter((m) => m.synced).length).toBe(4);
    const refused = node.refused;
    await new Promise((res) => setTimeout(res, 1500));
    // Retrying every second, the waiting six would be refused again.
    expect(node.refused).toBe(refused);
    for (const m of mirrors.filter((m) => m.synced)) m.close();
    await expect.poll(() => mirrors.filter((m) => m.synced).length).toBe(8);
  });
});
