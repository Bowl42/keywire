import { create, toBinary } from "@bufbuild/protobuf";
import { hexToBytes } from "@noble/hashes/utils.js";
import { describe, expect, test } from "vitest";
import blobs from "../../../../../testdata/vectors/state/blob.json";
import envelopes from "../../../../../testdata/vectors/state/envelope.json";
import frames from "../../../../../testdata/vectors/state/frames.json";
import vectors from "../../../../../testdata/vectors/state/shared.json";
import traces from "../../../../../testdata/vectors/state/trace.json";
import {
  EnvelopeSchema,
  type SharedEntry,
  SharedEntrySchema,
} from "../gen/keywire/state/v1/state_pb.ts";
import type { Stream } from "../mux/stream.ts";
import { decode } from "../strict-proto.ts";
import { InvalidExchange } from "./errors.ts";
import {
  frameBoundOf,
  MAX_TRAILER,
  type SharedLimits,
  sharedLimits,
  stateLimits,
} from "./limits.ts";
import { bucket, compare, compareNames, type Entry, hash, Index, validEntry } from "./shared.ts";
import { hashList } from "./test-node.ts";
import { Conv, closedForm, decodeEnvelope, encodeEnvelope, VERSION } from "./wire.ts";

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const limits: SharedLimits = sharedLimits({}, stateLimits());
const now = vectors.nowMs;

function entry(h: string, l: SharedLimits = limits): Entry {
  const w: SharedEntry = decode(SharedEntrySchema, hexToBytes(h));
  if (w.timeMs > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("time past 2^53-1");
  const e = {
    id: w.id,
    value: w.value,
    deleted: w.deleted,
    timeMs: Number(w.timeMs),
    counter: w.counter,
    writer: w.writer,
  };
  if (!validEntry(e, l)) throw new Error("invalid");
  return e;
}

const encode = (e: Entry) =>
  hex(toBinary(SharedEntrySchema, create(SharedEntrySchema, { ...e, timeMs: BigInt(e.timeMs) })));

describe("shared state vectors", () => {
  test("reads, hashes and buckets entries as Go does", () => {
    for (const v of vectors.entries) {
      if (!v.valid) {
        expect(() => entry(v.hex), v.why).toThrow();
        continue;
      }
      const e = entry(v.hex);
      expect(hex(hash(vectors.collection, e)), v.why).toBe(v.hash);
      expect(bucket(vectors.collection, e.id), v.why).toBe(v.bucket);
      expect(encode(e), v.why).toBe(v.hex);
    }
  });

  test("orders writes as Go does", () => {
    for (const o of vectors.order) {
      expect(compare(entry(o.lower), entry(o.higher)), o.why).toBe(-1);
      expect(compare(entry(o.higher), entry(o.lower)), o.why).toBe(1);
    }
  });

  test("digests buckets as Go does", () => {
    const x = new Index(vectors.collection);
    const st = x.stage();
    for (const h of vectors.digests.entries)
      expect(st.merge(entry(h), now, limits, true)).toBe("applied");
    st.commit(() => 1n);
    expect(x.digests().map(hex)).toEqual(vectors.digests.buckets);
  });

  test("merges as Go does", () => {
    const l = { ...limits, ...vectors.merge.limits };
    const x = new Index(vectors.collection);
    for (const s of vectors.merge.steps) {
      const w = decode(SharedEntrySchema, hexToBytes(s.hex));
      const e = { ...w, timeMs: Number(w.timeMs) };
      const st = x.stage();
      expect(st.merge(e, now, l, true), s.why).toBe(s.outcome);
      st.commit(() => 1n);
    }
    expect(x.entries().map(encode)).toEqual(vectors.merge.ids);
  });

  test("clocks new writes as Go does", () => {
    for (const n of vectors.next) {
      const x = new Index(vectors.collection);
      for (const h of n.entries) x.set(entry(h), 1n);
      expect(x.stage().next(now), n.why).toEqual({ timeMs: n.timeMs, counter: n.counter });
    }
  });

  test("orders Unicode ids by their bytes, as Go does", () => {
    const ids = [...vectors.unicodeOrder].reverse().sort(compareNames);
    expect(ids).toEqual(vectors.unicodeOrder);
    expect(compareNames("\u{10000}", "￿")).toBeGreaterThan(0);
    expect(compareNames("", "퟿")).toBeGreaterThan(0);
  });
});

describe("state frames", () => {
  test("bounds derive as Go derives them", () => {
    for (const v of frames.vectors) {
      const { shared, ...given } = v.limits;
      const l = stateLimits(given);
      const sl: SharedLimits[] = [];
      for (let i = 0; i < shared.length; i += 2)
        sl.push(sharedLimits({ maxID: shared[i]!, maxValue: shared[i + 1]! }, l));
      expect(frameBoundOf(l, sl), v.why).toBe(v.bound);
    }
  });

  test("envelopes decode as Go decodes them, and are refused as Go refuses them", () => {
    const closed = closedForm({
      pageEntries: envelopes.pageEntries,
      maxCollections: envelopes.maxCollections,
    });
    const read = (h: string) => {
      const b = hexToBytes(h);
      const size = new DataView(b.buffer).getUint32(0);
      if (size > envelopes.bound || size !== b.length - 4) throw new Error("bad length");
      return decodeEnvelope(b.subarray(4), closed);
    };
    for (const v of envelopes.valid) {
      const env = read(v.hex);
      // A message carrying fields it does not declare decodes as v.as.
      expect(hex(encodeEnvelope(env)), v.why).toBe("as" in v ? v.as : v.hex);
    }
    for (const v of envelopes.refused) expect(() => read(v.hex), v.why).toThrow();
  });
});

describe("blob vectors", () => {
  test("BlobVectors: chunk hashes and digests as Go computes them", async () => {
    for (const v of blobs.vectors) {
      const data = new Uint8Array(v.size).map((_, i) => i % 251);
      const { hashes, digest } = await hashList(data, v.chunkSize);
      const got = Array.from({ length: hashes.length / 32 }, (_, i) =>
        hex(hashes.subarray(32 * i, 32 * i + 32)),
      );
      expect(got, v.why).toEqual(v.hashes);
      expect(hex(digest), v.why).toBe(v.digest);
    }
    expect(blobs.vectors[0]!.digest).toBe(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
  });
});

describe("trace vectors", () => {
  function conversation(h: string) {
    const bytes = hexToBytes(h);
    let read = 0;
    const stream = {
      read: async () => (read < bytes.length ? bytes.subarray(read, ++read) : null),
    } as unknown as Stream;
    return { conv: new Conv(stream, traces.bound, closedForm(traces)), read: () => read };
  }
  test("a request's trailer is taken up to MAX_TRAILER bytes, after a trace too", async () => {
    // A length-delimited field; lengths here stay under 2^14.
    const field = (num: number, b: Uint8Array): number[] => {
      const tag = num < 16 ? [num * 8 + 2] : [((num * 8 + 2) & 127) | 128, (num * 8 + 2) >> 7];
      const len = b.length < 128 ? [b.length] : [(b.length & 127) | 128, b.length >> 7];
      return [...tag, ...len, ...b];
    };
    const trailer = (num: number, n: number): number[] => {
      for (let l = n - 2; l >= 0; l--) {
        const f = field(num, new Uint8Array(l));
        if (f.length === n) return f;
      }
      throw new Error(String(n));
    };
    const framed = (version: boolean, body: number, fields: number[]): string => {
      const m = [...(version ? [0x08, VERSION] : []), ...field(body, new Uint8Array(fields))];
      return hex(new Uint8Array([0, 0, m.length >> 8, m.length & 255, ...m]));
    };
    const name = field(1, new TextEncoder().encode("q"));
    const id = field(1, new Uint8Array(16).fill(7));
    // The first frame of a valid trace sequence: its trace.
    const first = traces.valid[0]!.hex;
    const traced = first.slice(0, 8 + 2 * Number.parseInt(first.slice(0, 8), 16));
    for (const n of [MAX_TRAILER, MAX_TRAILER + 1])
      for (const [why, h] of [
        [
          "a query's args",
          framed(true, 7, [...name, ...field(2, new Uint8Array([1])), ...trailer(9, n)]),
        ],
        ["an absent payload", framed(true, 7, [...name, ...trailer(1000, n)])],
        [
          "a command",
          framed(true, 6, [
            ...id,
            ...field(2, new Uint8Array([99])),
            ...field(3, new Uint8Array([1])),
            ...trailer(4, n),
          ]),
        ],
        ["a channel open after a trace", traced + framed(false, 10, [...name, ...trailer(3, n)])],
      ] as const) {
        const got = conversation(h).conv.recvRequest();
        if (n === MAX_TRAILER) expect((await got)?.body.case, `${why}: ${n}`).toBeDefined();
        else await expect(got, `${why}: ${n}`).rejects.toThrow(InvalidExchange);
        if (n > MAX_TRAILER) {
          // With the stream silent after the trailer's first two bytes (its
          // tag, or the tag and the first of a two-byte one), the trailer is
          // refused at once, nothing past them read.
          const b = hexToBytes(h);
          const sent = b.length - n + 2;
          let read = 0;
          const stream = {
            read: async () =>
              read < sent ? b.subarray(read, ++read) : new Promise<never>(() => {}),
          } as unknown as Stream;
          const conv = new Conv(stream, traces.bound, closedForm(traces));
          await expect(conv.recvRequest(), `${why}: head only`).rejects.toThrow(InvalidExchange);
          expect(read, why).toBeLessThanOrEqual(sent);
        }
      }
  });
  test("a request's name not UTF-8 is refused before its payload is read", async () => {
    // A query named 0xff, declaring 100 bytes of args, of which none come.
    const m = [0x08, VERSION, 0x3a, 105, 0x0a, 1, 0xff, 0x12, 100];
    const b = new Uint8Array([0, 0, 0, m.length + 100, ...m]);
    let read = 0;
    const stream = {
      read: async () => (read < b.length ? b.subarray(read, ++read) : new Promise<never>(() => {})),
    } as unknown as Stream;
    const conv = new Conv(stream, traces.bound, closedForm(traces));
    await expect(conv.recvRequest()).rejects.toThrow(InvalidExchange);
    expect(read).toBeLessThanOrEqual(4 + 7);
  });
  test("trace strings reject trailing newlines and non-ASCII values", () => {
    const parent = traces.valid[0]!.parent;
    for (const value of [
      { parent: `${parent}\n`, state: "" },
      { parent, state: "a=b\n" },
      { parent, state: "a\n=b" },
      { parent, state: "a=é" },
    ]) {
      const body = toBinary(
        EnvelopeSchema,
        create(EnvelopeSchema, {
          version: 1,
          body: { case: "trace", value },
        }),
      );
      expect(() => decodeEnvelope(body, closedForm(traces))).toThrow();
    }
  });
  for (const v of traces.valid)
    test(v.why, async () => {
      const { conv } = conversation(v.hex);
      const trace = await conv.recv(true);
      expect(trace?.body).toMatchObject({
        case: "trace",
        value: { parent: v.parent, state: v.state },
      });
      expect(("as" in v ? v.as! : v.hex).startsWith(hex(encodeEnvelope(trace!)))).toBe(true);
      const expectedRequest = await conv.recv();
      expect(expectedRequest?.body.case).toBe(v.request === "sync_open" ? "syncOpen" : "info");
      expect(await conv.recv()).toBeNull();
      const request = conversation(v.hex);
      expect(await request.conv.recvRequest()).toEqual(expectedRequest);
    });
  for (const v of traces.refused)
    test(v.why, async () => {
      const { conv, read } = conversation(v.hex);
      await expect(
        (async () => {
          if (v.side === "opener") await conv.recvRequest();
          while (await conv.recv());
        })(),
      ).rejects.toThrow();
      if ("maxRead" in v) expect(read()).toBeLessThanOrEqual(v.maxRead!);
    });
});
