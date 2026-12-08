import { create } from "@bufbuild/protobuf";
import { hexToBytes } from "@noble/hashes/utils.js";
import { describe, expect, test } from "vitest";
import traces from "../../../../../testdata/vectors/state/trace.json";
import type { ExtensionLink } from "../extension.ts";
import { type Envelope, EnvelopeSchema } from "../gen/keywire/state/v1/state_pb.ts";
import { ResetError } from "../mux/errors.ts";
import type { Stream } from "../mux/stream.ts";
import { testPair } from "../mux/test-pair.ts";
import type { Role } from "../roster/types.ts";
import { stateLimits } from "./limits.ts";
import type { State, StateOptions } from "./state.ts";
import { memoryStore, type Store } from "./store.ts";
import { type Device, device, fromText, text } from "./test-links.ts";
import {
  type Body,
  CODE_INVALID,
  CODE_NOT_READY,
  CODE_REFUSED,
  Conv,
  closedForm,
  encodeEnvelope,
  VERSION,
} from "./wire.ts";

const BUCKETS = Array.from({ length: 16 }, () => new Uint8Array(32));
const peerKey = new Uint8Array(32).fill(5);
const closed = closedForm(stateLimits());

// raw connects d to a peer the test speaks for, in role peerRole.
function raw(d: Device, peerRole: Role, dialer = false) {
  const [sa, sb] = testPair({ maxStreams: 64, acceptBacklog: 32 });
  const roles = { local: d.role as Role, remote: peerRole };
  const link: ExtensionLink = {
    peer: peerKey,
    dialer,
    roles: () => roles,
    openStream: () => sa.openStream(),
  };
  d.ext.connected?.(link);
  void (async () => {
    for (;;) {
      let st: Stream;
      try {
        st = await sa.acceptStream();
      } catch {
        return;
      }
      d.ext.serve(link, st);
    }
  })();
  return {
    roles,
    // open opens a stream to d's State, as the peer.
    open: (bound = 1 << 20) => new Conv(sb.openStream(), bound, closed),
    // accept takes a stream d opened.
    accept: async (bound = 1 << 20) => new Conv(await sb.acceptStream(), bound, closed),
    end: () => {
      d.ext.ended?.(link);
      sa.close();
      sb.close();
    },
  };
}

// resetCode is the code the State reset c with: read to the end, then, as
// the State may have closed its side first, written to until refused.
async function resetCode(c: Conv): Promise<number> {
  try {
    while ((await c.stream.read()) !== null);
    for (let i = 0; i < 100; i++) {
      await c.stream.write(new Uint8Array(1));
      await new Promise((r) => setTimeout(r, 10));
    }
  } catch (e) {
    if (e instanceof ResetError) return e.code;
    throw e;
  }
  return -1;
}

const entry = (id: string, v: string, writer = peerKey) => ({
  id,
  value: text.encode(v),
  timeMs: BigInt(Date.now()),
  writer,
});

// summarised are the collections a sync summary names.
const summarised = (env: Envelope | null) =>
  env?.body.case === "syncSummary"
    ? env.body.value.collections.map((x) => x.collection)
    : undefined;

const opts: StateOptions = { debounceMs: 5, collections: [{ name: "s" }] };

const value = (s: State, id: string) => {
  const r = s.get("s", id);
  return r && fromText.decode(r.data);
};

describe("a State's shared stream", () => {
  test("SummaryBeforeBatches: the responder sends its summary, then what differs", async () => {
    const a = await device(opts, "owner");
    await a.state.ready();
    await a.state.update((tx) => tx.put("s", "k", text.encode("v")));
    const p = raw(a, "owner");
    try {
      const c = p.open();
      await c.send({
        case: "syncOpen",
        value: {
          collections: [
            { collection: "s", buckets: BUCKETS },
            { collection: "t", buckets: BUCKETS },
          ],
        },
      });
      const first = await c.recv();
      expect(first?.body.case).toBe("syncSummary");
      // Only the intersection is summarised.
      expect(summarised(first)).toEqual(["s"]);
      const second = await c.recv();
      expect(second?.body.case).toBe("syncBatch");
      await c.stream.closeWrite();
      expect(await c.recv()).toBeNull();
    } finally {
      p.end();
    }
  });

  test("PartialExchangeKeepsMerged, RoleCheckedBeforeEachBatch", async () => {
    const a = await device(opts, "owner");
    await a.state.ready();
    const p = raw(a, "owner");
    try {
      const c = p.open();
      await c.send({
        case: "syncOpen",
        value: { collections: [{ collection: "s", buckets: BUCKETS }] },
      });
      expect((await c.recv())?.body.case).toBe("syncSummary");
      await c.send({ case: "syncBatch", value: { collection: "s", entries: [entry("a", "1")] } });
      await expect.poll(() => value(a.state, "a")).toBe("1");
      // Demoted meanwhile, the peer's next batch is refused.
      p.roles.remote = "member";
      await c.send({ case: "syncBatch", value: { collection: "s", entries: [entry("b", "2")] } });
      expect(await resetCode(c)).toBe(CODE_INVALID);
      expect(value(a.state, "a")).toBe("1");
      expect(value(a.state, "b")).toBeUndefined();
    } finally {
      p.end();
    }
  });

  test("QueuedBatchRecheckedAfterDemotion: a batch waiting its turn is judged by the roles then", async () => {
    const inner = memoryStore();
    let gate: Promise<void> | undefined;
    const store: Store = {
      ...inner,
      write: async (c) => {
        await gate;
        return inner.write(c);
      },
    };
    const a = await device({ ...opts, store }, "owner");
    await a.state.ready();
    const p = raw(a, "owner");
    try {
      const c = p.open();
      await c.send({
        case: "syncOpen",
        value: { collections: [{ collection: "s", buckets: BUCKETS }] },
      });
      expect((await c.recv())?.body.case).toBe("syncSummary");
      // The exchange is past its own turn in the queue: a local update now
      // holds the queue, and the peer's batch, relaying another device's
      // write, arrives behind it.
      const held = Promise.withResolvers<void>();
      gate = held.promise;
      const blocked = a.state.update((tx) => tx.put("s", "local", text.encode("1")));
      await c.send({
        case: "syncBatch",
        value: { collection: "s", entries: [entry("x", "1", new Uint8Array(32).fill(6))] },
      });
      await new Promise((r) => setTimeout(r, 50));
      p.roles.remote = "member";
      gate = undefined;
      held.resolve();
      await blocked;
      expect(await resetCode(c)).toBe(CODE_INVALID);
      expect(value(a.state, "x")).toBeUndefined();
      expect(value(a.state, "local")).toBe("1");
    } finally {
      p.end();
    }
  });

  test("MemberEntriesForOwnersCollectionRefused, and a member gives only its own writes", async () => {
    const a = await device(
      { ...opts, collections: [{ name: "s" }, { name: "n", participants: "admitted" }] },
      "owner",
    );
    await a.state.ready();
    const p = raw(a, "member");
    try {
      const c = p.open();
      await c.send({
        case: "syncOpen",
        value: {
          collections: [
            { collection: "n", buckets: BUCKETS },
            { collection: "s", buckets: BUCKETS },
          ],
        },
      });
      const sum = await c.recv();
      expect(summarised(sum)).toEqual(["n"]);
      await c.send({
        case: "syncBatch",
        value: {
          collection: "n",
          entries: [entry("mine", "1"), entry("theirs", "2", new Uint8Array(32).fill(6))],
        },
      });
      await expect.poll(() => a.state.get("n", "mine")).toBeDefined();
      expect(a.state.get("n", "theirs")).toBeUndefined();
      await c.send({ case: "syncBatch", value: { collection: "s", entries: [entry("k", "1")] } });
      expect(await resetCode(c)).toBe(CODE_INVALID);
      expect(a.state.get("s", "k")).toBeUndefined();
    } finally {
      p.end();
    }
  });

  test("BatchBeforeSummaryResets, UnnamedCollectionInSummaryResets", async () => {
    for (const reply of [
      { case: "syncBatch", value: { collection: "s", entries: [entry("a", "1")] } },
      { case: "syncSummary", value: { collections: [{ collection: "t", buckets: BUCKETS }] } },
    ] as Body[]) {
      const a = await device(opts, "owner");
      await a.state.ready();
      const p = raw(a, "owner", true);
      try {
        await a.state.update((tx) => tx.put("s", "k", text.encode("v")));
        const c = await p.accept();
        expect((await c.recv())?.body.case).toBe("syncOpen");
        await c.send(reply);
        expect(await resetCode(c)).toBe(CODE_INVALID);
        expect(a.state.get("s", "a")).toBeUndefined();
      } finally {
        p.end();
      }
    }
  });

  test("a batch out of order, an entry twice, or an empty batch resets", async () => {
    for (const entries of [
      [entry("b", "1"), entry("a", "1")],
      [entry("a", "1"), entry("a", "2")],
      [],
      [{ ...entry("a", "1"), writer: new Uint8Array(31).fill(1) }],
    ]) {
      const a = await device(opts, "owner");
      await a.state.ready();
      const p = raw(a, "owner");
      try {
        const c = p.open();
        await c.send({
          case: "syncOpen",
          value: { collections: [{ collection: "s", buckets: BUCKETS }] },
        });
        await c.recv();
        await c.send({ case: "syncBatch", value: { collection: "s", entries } });
        expect(await resetCode(c)).toBe(CODE_INVALID);
      } finally {
        p.end();
      }
    }
  });

  test("a frame past the bound is refused on its length alone", async () => {
    const a = await device(opts, "owner");
    await a.state.ready();
    const p = raw(a, "owner");
    try {
      const c = p.open();
      const head = new Uint8Array(4);
      new DataView(head.buffer).setUint32(0, a.state.settings.frameBound + 1);
      await c.stream.write(head);
      expect(await resetCode(c)).toBe(CODE_INVALID);
    } finally {
      p.end();
    }
  });

  test("a request of another version is answered with the versions spoken", async () => {
    const a = await device(opts, "owner");
    await a.state.ready();
    const p = raw(a, "owner");
    try {
      // Whatever the body: one that does not decode in this version is
      // answered all the same.
      const otherBlob = Uint8Array.of(
        0x08,
        2,
        0xca,
        0x01,
        9,
        0x08,
        5,
        0x12,
        5,
        104,
        101,
        108,
        108,
        111,
      );
      const frames = [
        encodeEnvelope(create(EnvelopeSchema, { version: 2, body: { case: "info", value: {} } })),
        encodeEnvelope(create(EnvelopeSchema, { version: 3, body: { case: "info", value: {} } })),
        Uint8Array.of(0, 0, 0, otherBlob.length, ...otherBlob),
      ];
      for (const frame of frames) {
        const c = p.open();
        await c.stream.write(frame);
        const got = await c.raw();
        expect(got?.version).toBe(1);
        expect(got?.body.case).toBe("failure");
        expect(got?.body.value).toMatchObject({ code: "version", supported: [1] });
      }
      // A first message without its version breaks the protocol.
      const d = p.open();
      await d.stream.write(
        encodeEnvelope(create(EnvelopeSchema, { body: { case: "info", value: {} } })),
      );
      expect(await resetCode(d)).toBe(CODE_INVALID);
    } finally {
      p.end();
    }
  });

  test("an owned request is forbidden: a TypeScript State serves none", async () => {
    const a = await device(opts, "owner");
    await a.state.ready();
    const p = raw(a, "owner");
    try {
      const c = p.open();
      await c.send({ case: "info", value: {} });
      expect((await c.recv())?.body.value).toMatchObject({ code: "forbidden" });
    } finally {
      p.end();
    }
  });

  test("exchanges past syncsPerConn are refused, code 1; before ready, code 2", async () => {
    const a = await device({ ...opts, limits: { syncsPerConn: 1 } }, "owner");
    await a.state.ready();
    const p = raw(a, "owner");
    try {
      const first = p.open();
      await first.send({ case: "syncOpen", value: { collections: [] } });
      expect((await first.recv())?.body.case).toBe("syncSummary");
      const second = p.open();
      await second.send({ case: "syncOpen", value: { collections: [] } });
      expect(await resetCode(second)).toBe(CODE_REFUSED);
    } finally {
      p.end();
    }
    const b = await device(opts, "owner", false);
    const q = raw(b, "owner");
    try {
      const c = q.open();
      await c.send({ case: "syncOpen", value: { collections: [] } });
      expect(await resetCode(c)).toBe(CODE_NOT_READY);
    } finally {
      q.end();
    }
  });

  test("FirstMessageTimeout: a stream with no request is reset after requestTimeoutMs", async () => {
    const a = await device({ ...opts, requestTimeoutMs: 1000 }, "owner");
    await a.state.ready();
    const p = raw(a, "owner");
    try {
      const c = p.open();
      await c.stream.write(new Uint8Array(0));
      const t = Date.now();
      expect(await resetCode(c)).toBe(CODE_INVALID);
      expect(Date.now() - t).toBeGreaterThanOrEqual(900);
    } finally {
      p.end();
    }
  });
});

// chunkStream reads the chunks given, then ends, and keeps nothing written.
function chunkStream(chunks: Uint8Array[]): Stream {
  return {
    read: async () => chunks.shift() ?? null,
    write: async () => {},
  } as unknown as Stream;
}

describe("framing", () => {
  const frames = [
    encodeEnvelope(create(EnvelopeSchema, { version: 1, body: { case: "info", value: {} } })),
    encodeEnvelope(
      create(EnvelopeSchema, {
        body: { case: "query", value: { name: "q", args: text.encode("x") } },
      }),
    ),
  ];
  const both = new Uint8Array(frames[0]!.length + frames[1]!.length);
  both.set(frames[0]!);
  both.set(frames[1]!, frames[0]!.length);

  test("reads messages split across chunks and packed into one", async () => {
    // Every byte its own chunk, then both in one chunk.
    for (const chunks of [Array.from(both, (b) => Uint8Array.of(b)), [both.slice()]]) {
      const c = new Conv(chunkStream(chunks), 1 << 16, closed);
      expect((await c.recv())?.body.case).toBe("info");
      const q = await c.recv();
      expect(q?.body.case).toBe("query");
      expect(await c.recv()).toBeNull();
    }
  });

  test("rejects a message over the limit before reading it", async () => {
    const reads: number[] = [];
    const chunks = [frames[0]!.slice()];
    const st = {
      read: async () => {
        reads.push(1);
        return chunks.shift() ?? null;
      },
    } as unknown as Stream;
    const c = new Conv(st, frames[0]!.length - 5, closed);
    await expect(c.recv()).rejects.toThrow(/past its bound/);
    // Only the chunk holding the length was read.
    expect(reads).toHaveLength(1);
  });

  test("rejects a stream that ends mid-message", async () => {
    for (const cut of [2, 4, frames[0]!.length - 1]) {
      const c = new Conv(chunkStream([frames[0]!.slice(0, cut)]), 1 << 16, closed);
      await expect(c.recv(), String(cut)).rejects.toThrow(/cut short/);
    }
  });
});

const traceBody = {
  case: "trace",
  value: {
    parent: "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
    state: "a=b, tenant@system=value",
  },
} as const;

describe("trace requests", () => {
  test.each([[0x08], [0xa2, 0x02]])(
    "a forbidden post-trace prefix resets an open stream promptly: %j",
    async (...tag) => {
      const a = await device({ ...opts, requestTimeoutMs: 10_000 }, "owner");
      await a.state.ready();
      const p = raw(a, "owner");
      try {
        const c = p.open();
        await c.send(traceBody);
        const prefix = new Uint8Array(4 + tag.length);
        new DataView(prefix.buffer).setUint32(
          0,
          tag[0] === 0x08 ? a.state.settings.frameBound : 62,
        );
        prefix.set(tag, 4);
        await c.stream.write(prefix);
        // Leave the write side open and send no field contents. The test's
        // deadline is much shorter than RequestTimeout.
        expect(await resetCode(c)).toBe(CODE_INVALID);
      } finally {
        p.end();
      }
    },
    2000,
  );

  test("trace refusals reset the stream with code zero", async () => {
    const a = await device(opts, "owner");
    await a.state.ready();
    const p = raw(a, "owner");
    try {
      for (const v of traces.refused) {
        if (v.side !== "opener" || v.why === "trace after request") continue;
        const c = p.open();
        await c.stream.write(hexToBytes(v.hex));
        await c.stream.closeWrite();
        expect(await resetCode(c), v.why).toBe(CODE_INVALID);
      }
      // After an accepted request, context is also forbidden.
      const c = p.open();
      await c.send({ case: "syncOpen", value: { collections: [] } });
      expect((await c.recv())?.body.case).toBe("syncSummary");
      await c.send(traceBody);
      expect(await resetCode(c)).toBe(CODE_INVALID);
    } finally {
      p.end();
    }
  });

  test("responder trace refusals reset the stream with code zero", async () => {
    for (const v of traces.refused.filter((v) => v.side === "responder")) {
      const a = await device(opts, "owner");
      await a.state.ready();
      const p = raw(a, "owner", true);
      try {
        await a.state.update((tx) => tx.put("s", "k", text.encode("v")));
        const c = await p.accept();
        expect((await c.recv())?.body.case).toBe("syncOpen");
        await c.stream.write(hexToBytes(v.hex));
        expect(await resetCode(c), v.why).toBe(CODE_INVALID);
      } finally {
        p.end();
      }
    }
  });

  test("a peer sync_open succeeds after trace context", async () => {
    const a = await device(opts, "owner");
    await a.state.ready();
    const p = raw(a, "owner");
    try {
      const c = p.open();
      await c.send(traceBody);
      await c.send({
        case: "syncOpen",
        value: { collections: [{ collection: "s", buckets: BUCKETS }] },
      });
      expect(summarised(await c.recv())).toEqual(["s"]);
      await c.stream.closeWrite();
      expect(await c.recv()).toBeNull();
    } finally {
      p.end();
    }
  });

  test.each([false, true])(
    "one deadline covers a trickled trace and request: complete trace %s",
    async (complete) => {
      const a = await device({ ...opts, requestTimeoutMs: 1000 }, "owner");
      await a.state.ready();
      const p = raw(a, "owner");
      try {
        const c = p.open();
        const frame = encodeEnvelope(create(EnvelopeSchema, { version: 1, body: traceBody }));
        const start = Date.now();
        await c.stream.write(frame.subarray(0, 8));
        await new Promise((resolve) => setTimeout(resolve, 600));
        await c.stream.write(frame.subarray(8, complete ? frame.length : frame.length - 1));
        expect(await resetCode(c)).toBe(CODE_INVALID);
        expect(Date.now() - start).toBeGreaterThanOrEqual(900);
        expect(Date.now() - start).toBeLessThan(1500);
      } finally {
        p.end();
      }
    },
  );
});

describe("feeds on the wire", () => {
  test("a feed request and its batches go in version 1, as every other exchange", async () => {
    const written: Uint8Array[] = [];
    const batch = encodeEnvelope(
      create(EnvelopeSchema, {
        version: VERSION,
        body: { case: "feed", value: { reset: true, epoch: new Uint8Array(16), synced: true } },
      }),
    );
    const st = {
      read: async () => (written.length > 0 ? batch.slice() : null),
      write: async (b: Uint8Array) => {
        written.push(b);
      },
    } as unknown as Stream;
    const c = new Conv(st, 1 << 16, closed);
    await c.send({ case: "subscribeFeed", value: { feed: "f" } });
    const sent = await new Conv(chunkStream([written[0]!]), 1 << 16, closed).recvRequest();
    expect(sent).toMatchObject({ version: VERSION, body: { case: "subscribeFeed" } });
    expect((await c.recv())?.body.case).toBe("feed");
  });
});
