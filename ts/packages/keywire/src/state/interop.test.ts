// A TypeScript State against the Go keywire-peer's: owned collections,
// logs, feeds, commands, queries, blobs and channels the Go Nodes serve, and a
// shared collection TypeScript and Go replicate together.
import { afterEach, beforeAll, describe, expect, inject, test } from "vitest";
import { Client } from "../client.ts";
import type { Conn } from "../conn.ts";
import { dial } from "../conn.ts";
import { dialVia, dialViaRelay } from "../forward.ts";
import { generateKeypair, type Keypair, pair, Roster } from "../index.ts";
import { fromHex } from "../noise/testutil.ts";
import { InvalidExchange, Stopped } from "./errors.ts";
import { MAX_TRAILER, stateLimits } from "./limits.ts";
import {
  type BlobRead,
  type FeedCursor,
  type FeedEntry,
  type LogSubscription,
  newCommandId,
  type Remote,
} from "./remote.ts";
import { type CollectionSpec, DEFAULT_SERVICE, State, type StateOptions } from "./state.ts";
import { Conv, closedForm, VERSION } from "./wire.ts";

const echo = inject("echo");
const network = fromHex(echo.network);
const nodeKey = fromHex(echo.key);
const forwardKey = fromHex(echo.forwardKey);
const text = new TextEncoder();
const fromText = new TextDecoder();
const payload = (...fields: string[]) => text.encode(fields.join("\0"));
const decode = (b: Uint8Array | undefined) => (b ? fromText.decode(b) : undefined);
const hexOf = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

// BLOB_CHUNK is keywire-peer's ChunkSize (state.go).
const BLOB_CHUNK = 1 << 16;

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

// shared is the shared collection keywire-peer declares (state.go).
const shared: CollectionSpec = {
  name: "shared",
  participants: "admitted",
  limits: { maxValue: 256 << 10, maxBytes: 4 << 20 },
};

// One key of its own per test file and environment: other tests'
// connections share the client key, and the Node keeps a few pairings.
interface Paired {
  keypair: Keypair;
  records: Uint8Array[];
}
const devices: Paired[] = [];
async function paired(name: string): Promise<Paired> {
  const keypair = await generateKeypair();
  const { records } = await pair(echo.url, {
    app: "interop",
    network,
    keypair,
    remote: nodeKey,
    name,
    secret: fromHex(echo.invite),
  });
  return { keypair, records };
}

beforeAll(async () => {
  devices.push(await paired("State device A"), await paired("State device B"));
});

interface Device {
  state: State;
  client: Client;
  conns: Conn[];
  node: Remote;
  drop(): void;
}

const opened: Device[] = [];
afterEach(async () => {
  for (const d of opened.splice(0)) {
    d.client.close();
    await d.state.close();
  }
});

// device runs a Client with a State of the paired device's on it; its
// Remote follows the echo Node. drop closes every connection it made.
async function device(i = 0, opts: Partial<StateOptions> = {}): Promise<Device> {
  const { keypair, records } = devices[i]!;
  const state = await State.open({
    collections: [shared],
    debounceMs: 10,
    ...opts,
    limits: { chunkSize: BLOB_CHUNK, ...opts.limits },
  });
  const conns: Conn[] = [];
  const kept = async (c: Promise<Conn>) => {
    const conn = await c;
    conns.push(conn);
    return conn;
  };
  const client = new Client({
    app: "interop",
    network,
    keypair,
    roster: Roster.open(network, records, Date.now()),
    events: null,
    extensions: [state.extension()],
    retryMinMs: 10,
    dialers: {
      direct: (...a) => kept(dial(...a)),
      forwarded: (...a) => kept(dialVia(...a)),
      relayed: (...a) => kept(dialViaRelay(...a)),
    },
  });
  await state.ready();
  const d: Device = {
    state,
    client,
    conns,
    node: state.node(nodeKey),
    drop: () => {
      for (const c of conns.splice(0)) c.close();
    },
  };
  opened.push(d);
  return d;
}

async function until(cond: () => boolean, what: string, ms = 10_000): Promise<void> {
  const deadline = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 5));
  }
}

const connected = (r: Remote) => until(() => r.state === "connected", "a link to the Node");
const unique = (prefix: string) => `${prefix}-${crypto.randomUUID()}`;

describe("a TypeScript State with a Go Node", () => {
  test("mirrors a collection: snapshot, then changes", async () => {
    const { node } = await device();
    const coll = unique("coll");
    expect(await node.command("put", payload(coll, "a", "1"))).toEqual({
      accepted: true,
      result: new Uint8Array(),
    });
    await node.command("put", payload(coll, "b", "1"));
    const m = node.mirror(coll);
    await until(() => m.synced && m.size === 2, "snapshot");
    await node.command("put", payload(coll, "a", "2"));
    await node.command("delete", payload(coll, "b"));
    await until(() => m.size === 1 && decode(m.get("a")?.data) === "2", "changes");
  });

  test("tells an empty collection has caught up", async () => {
    const { node } = await device();
    const m = node.mirror(unique("coll"));
    await until(() => m.synced, "caught up");
    expect(m.size).toBe(0);
  });

  test("keeps mirroring across reconnects, with commands sent while offline", async () => {
    const d = await device();
    const coll = unique("coll");
    await d.node.command("put", payload(coll, "a", "1"));
    const m = d.node.mirror(coll);
    await until(() => m.synced && m.size === 1, "snapshot");
    d.drop();
    const offline = d.node.command("put", payload(coll, "b", "1"));
    await d.node.command("delete", payload(coll, "a"));
    expect(await offline).toEqual({ accepted: true, result: new Uint8Array() });
    await until(() => m.size === 1 && m.get("b") !== undefined, "changes after reconnect");
  });

  test("follows a log from its tail and resumes without gaps", async () => {
    const d = await device();
    const log = unique("log");
    await d.node.command("append", payload(log, "0", "1", "2", "3", "4"));
    const got: string[] = [];
    let resets = 0;
    const sub: LogSubscription = d.node.log(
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
    await until(() => got.length === 3, "tail");
    expect(got).toEqual(["2", "3", "4"]);
    d.drop();
    await d.node.command("append", payload(log, "5"));
    await until(() => got.length === 4, "entry after reconnect");
    expect(got).toEqual(["2", "3", "4", "5"]);
    expect(resets).toBe(1);
    expect(sub.offset).toBe(6n);
  });

  test("a catch-up of several pages says only at its last that it reached the head", async () => {
    const d = await device();
    const empty: boolean[] = [];
    d.node.log(unique("log"), { entries: (_, e, synced) => empty.push(e.length === 0 && synced) });
    await until(() => empty.length === 1, "the empty log");
    expect(empty).toEqual([true]);
    const log = unique("log");
    // More than the Node's PageEntries (1024).
    const n = 1500;
    await d.node.command("append", payload(log, ...Array.from({ length: n }, () => "x")));
    const synced: boolean[] = [];
    let got = 0;
    d.node.log(log, {
      entries: (_, e, s) => {
        got += e.length;
        synced.push(s);
      },
    });
    await until(() => got === n, "the catch-up");
    expect(synced.length).toBeGreaterThan(1);
    expect(synced.at(-1)).toBe(true);
    expect(synced.slice(0, -1).every((s) => !s)).toBe(true);
  });

  test("a command kept and sent again under its id, as after a restart, runs once", async () => {
    const log = unique("log");
    const p = {
      id: newCommandId(),
      name: "append",
      payload: payload(log, "a"),
      sinceMs: Date.now(),
    };
    const before = await device();
    expect(await before.node.resume(p)).toEqual({ accepted: true, result: new Uint8Array() });
    before.client.close();
    await before.state.close();
    const after = await device();
    expect(await after.node.resume(p)).toEqual({ accepted: true, result: new Uint8Array() });
    const got: string[] = [];
    after.node.log(log, { entries: (_, e) => got.push(...e.map((x) => fromText.decode(x))) });
    await until(() => got.length > 0, "the log");
    // Another device's command under the same id is its own.
    expect(await (await device(1)).node.resume(p)).toEqual({
      accepted: true,
      result: new Uint8Array(),
    });
    await until(() => got.length === 2, "the other device's entry");
    expect(got).toEqual(["a", "a"]);
  });

  test("a log followed on from entries kept from before gets only those after", async () => {
    const d = await device();
    const log = unique("log");
    await d.node.command("append", payload(log, "0", "1", "2"));
    let epoch: Uint8Array = new Uint8Array();
    const first = d.node.log(log, {
      reset: (_, e) => {
        epoch = e;
      },
      entries: () => {},
    });
    await until(() => first.offset === 3n, "the log");
    first.close();
    await d.node.command("append", payload(log, "3"));
    const got: string[] = [];
    let resets = 0;
    d.node.log(
      log,
      {
        reset: () => resets++,
        entries: (offset, e) => {
          expect(offset).toBe(3n);
          got.push(...e.map((x) => fromText.decode(x)));
        },
      },
      { from: { epoch, offset: 3n } },
    );
    await until(() => got.length > 0, "the entry after");
    expect(got).toEqual(["3"]);
    expect(resets).toBe(0);
  });

  test("reads earlier entries of a log, once", async () => {
    const d = await device();
    const log = unique("log");
    await d.node.command("append", payload(log, "0", "1", "2", "3", "4"));
    let epoch: Uint8Array = new Uint8Array();
    let from = -1n;
    d.node.log(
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
    await until(() => from === 3n, "tail");
    const earlier = await d.node.readLog(log, epoch, from, 2);
    expect(earlier.offset).toBe(1n);
    expect(earlier.entries.map((e) => fromText.decode(e))).toEqual(["1", "2"]);
    await expect(d.node.readLog(log, new Uint8Array(16).fill(7), from, 2)).rejects.toMatchObject({
      code: "stale",
    });
  });

  test("reads earlier entries over several pages in one ask, in log order", async () => {
    const d = await device();
    const log = unique("log");
    // 20 entries of 40 KB: past the Node's PageBytes (256 KiB) three times.
    const entry = (i: number) => `${i}:`.padEnd(40_000, "x");
    for (let c = 0; c < 4; c++)
      await d.node.command(
        "append",
        payload(log, ...Array.from({ length: 5 }, (_, i) => entry(c * 5 + i))),
      );
    let epoch: Uint8Array = new Uint8Array();
    d.node.log(
      log,
      {
        reset: (_, e) => {
          epoch = e;
        },
        entries: () => {},
      },
      { tail: 1 },
    );
    await until(() => epoch.length === 16, "the epoch");
    const all = await d.node.readLog(log, epoch, 20n, 20);
    expect(all.offset).toBe(0n);
    expect(all.entries.map((e) => fromText.decode(e))).toEqual(
      Array.from({ length: 20 }, (_, i) => entry(i)),
    );
    const some = await d.node.readLog(log, epoch, 15n, 7);
    expect(some.offset).toBe(8n);
    expect(some.entries.map((e) => fromText.decode(e))).toEqual(
      Array.from({ length: 7 }, (_, i) => entry(8 + i)),
    );
  });

  test("reads a blob of several chunks, each verified, as the Go Node hashed it", async () => {
    const { node } = await device();
    await connected(node);
    const size = 600_000;
    const read = await node.readBlob(`blob/${size}`);
    expect(read.size).toBe(size);
    const got = await drain(read);
    expect(got.data.every((b, i) => b === i % 256)).toBe(true);
    expect(got.chunks.map((c) => c.length)).toEqual([
      ...Array(9).fill(BLOB_CHUNK),
      size - 9 * BLOB_CHUNK,
    ]);
    const empty = await node.readBlob("blob/0");
    expect(empty.size).toBe(0);
    expect((await drain(empty)).chunks).toEqual([]);
    // A variant reaches the Go source as given: it answers it reversed.
    expect(
      (await drain(await node.readBlob("blob/0", { variant: Uint8Array.of(1, 2, 3) }))).data,
    ).toEqual(Uint8Array.of(3, 2, 1));
    await expect(node.readBlob(`blob/${size}`, { maxSize: size - 1 })).rejects.toMatchObject({
      code: "too_large",
    });
    await expect(node.readBlob("blob/none")).rejects.toMatchObject({ code: "not_found" });
  });

  test("writes a blob of several chunks, and reads it back under the same digest", async () => {
    const { node } = await device();
    await connected(node);
    const data = new Uint8Array(600_000).map((_, i) => (i * 7) % 256);
    const name = await node.writeBlob("kept/", new Blob([data]));
    expect(name).toMatch(/^kept\/[0-9a-f]{64}$/);
    expect(await node.writeBlob("kept/", new Blob([data]))).toBe(name);
    const back = await node.readBlob(name);
    expect(hexOf(back.digest)).toBe(name.slice("kept/".length));
    expect((await drain(back)).data).toEqual(data);
    await expect(
      node.writeBlob("kept/", new Blob([new Uint8Array((4 << 20) + 1)])),
    ).rejects.toMatchObject({
      code: "too_large",
    });
    await expect(node.writeBlob("none/", new Blob([data]))).rejects.toMatchObject({
      code: "not_found",
    });
    // Refused before any of it was sent, the link still serves.
    expect((await node.readBlob("blob/3")).size).toBe(3);
  });

  test("resumes a read and a write cut off, from where each stopped", async () => {
    const { node } = await device();
    await connected(node);
    // The Go source fails the first read past its first chunk.
    const size = 300_000;
    const name = `cut/${size}-${crypto.randomUUID()}`;
    const first = await node.readBlob(name);
    const reader = first.stream.getReader();
    const head = await reader.read();
    expect(head.value?.length).toBe(BLOB_CHUNK);
    await expect(reader.read()).rejects.toMatchObject({ code: "internal" });
    const rest = await node.readBlob(name, { from: { offset: BLOB_CHUNK, digest: first.digest } });
    const all = new Uint8Array(size);
    all.set(head.value!, 0);
    all.set((await drain(rest)).data, BLOB_CHUNK);
    expect(all.every((b, i) => b === i % 256)).toBe(true);
    // The Go sink fails the first attempt of each upload after its first
    // chunk; the next sends the rest only.
    const data = new Uint8Array(size).map((_, i) => (i * 3) % 256);
    await expect(node.writeBlob("cut/", new Blob([data]))).rejects.toMatchObject({
      code: "internal",
    });
    const kept = await node.writeBlob("cut/", new Blob([data]));
    expect((await drain(await node.readBlob(kept))).data).toEqual(data);
  });

  test("refuses a corrupt chunk and another chunk size", async () => {
    const { node } = await device();
    await connected(node);
    const read = await node.readBlob(`corrupt/${3 * BLOB_CHUNK}`);
    const reader = read.stream.getReader();
    expect((await reader.read()).value?.length).toBe(BLOB_CHUNK);
    expect((await reader.read()).value?.length).toBe(BLOB_CHUNK);
    await expect(reader.read()).rejects.toMatchObject({ code: "corrupt" });
    const other = await device(0, { limits: { chunkSize: 1 << 20 } });
    await connected(other.node);
    await expect(other.node.readBlob("blob/3")).rejects.toMatchObject({ code: "chunk_size" });
    await expect(other.node.writeBlob("kept/", new Blob([Uint8Array.of(1)]))).rejects.toMatchObject(
      {
        code: "chunk_size",
      },
    );
  });

  test("writes more blobs at once than the Node takes at once, each of them", async () => {
    const { node } = await device();
    await connected(node);
    const blobs = Array.from({ length: 12 }, (_, n) =>
      new Uint8Array(600_000).map((_, i) => (i * 7 + n) % 256),
    );
    const names = await Promise.all(blobs.map((b) => node.writeBlob("kept/", new Blob([b]))));
    expect(new Set(names).size).toBe(blobs.length);
  });

  test("a smaller client reports the Go Node's incompatible frame bound", async () => {
    const { node } = await device(0, { limits: { maxValue: 256 << 10 } });
    await until(() => node.state === "closed", "incompatible Info");
    expect(node.error).toBeInstanceOf(InvalidExchange);
    expect(String(node.error)).toContain("564579");
  });

  test("a full sized query fits the default frame and one extra byte is refused", async () => {
    const maxQueryArgs = 512 << 10;
    const { node } = await device(0, { limits: { maxQueryArgs } });
    await connected(node);
    expect(node.info()?.frameBound).toBe(564579);
    const answer = await node.query("upper", new Uint8Array(maxQueryArgs).fill(97));
    expect(answer.length).toBe(maxQueryArgs);
    expect(answer.every((byte) => byte === 65)).toBe(true);
    await expect(node.query("upper", new Uint8Array(maxQueryArgs + 1))).rejects.toThrow(RangeError);
  });

  test("asks a query, or learns why not", async () => {
    const { node } = await device();
    await connected(node);
    expect(fromText.decode(await node.query("upper", text.encode("ab c")))).toBe("AB C");
    await expect(node.query("upper", new Uint8Array(0))).rejects.toMatchObject({
      code: "invalid",
    });
    await expect(node.query("none", text.encode("x"))).rejects.toMatchObject({
      code: "not_found",
    });
  });

  test("a query waits for a link, also after one is lost, and fails once closed", async () => {
    const d = await device();
    const early = d.node.query("upper", text.encode("ab"));
    expect(fromText.decode(await early)).toBe("AB");
    d.drop();
    expect(fromText.decode(await d.node.query("upper", text.encode("cd")))).toBe("CD");
    // A Remote of a Node no link reaches waits, until it is closed.
    const nowhere = d.state.node(new Uint8Array(32).fill(3));
    const waiting = nowhere.query("upper", text.encode("x"));
    nowhere.close();
    await expect(waiting).rejects.toThrow();
  });

  test("a command resent after a dropped link runs once", async () => {
    const d = await device();
    const id = unique("counter");
    const m = d.node.mirror("counters");
    await connected(d.node);
    const done = d.node.command("slow-incr", text.encode(id));
    await new Promise((r) => setTimeout(r, 50));
    d.drop();
    expect(await done).toEqual({ accepted: true, result: new Uint8Array() });
    await until(() => m.get(id) !== undefined, "counter");
    await new Promise((r) => setTimeout(r, 400));
    expect(decode(m.get(id)?.data)).toBe("1");
  });

  test("reads a command's outcome back by id, with the Go Node's digest", async () => {
    const { node } = await device();
    await connected(node);
    const digest = async (name: string, payload: Uint8Array) => {
      const n = text.encode(name);
      const head = text.encode("keywire state command\0");
      const b = new Uint8Array(head.length + 2 + n.length + payload.length);
      b.set(head);
      new DataView(b.buffer).setUint16(head.length, n.length);
      b.set(n, head.length + 2);
      b.set(payload, head.length + 2 + n.length);
      return new Uint8Array(await crypto.subtle.digest("SHA-256", b));
    };
    const p = payload(unique("coll"), "a", "1");
    const id = newCommandId();
    expect(await node.resume({ id, name: "put", payload: p, sinceMs: Date.now() })).toEqual({
      accepted: true,
      result: new Uint8Array(),
    });
    const got = await node.outcome(id);
    expect(got).toMatchObject({ state: "accepted", epoch: node.info()?.outcomeEpoch });
    expect(got.state === "accepted" && got.digest).toEqual(await digest("put", p));
    const refused = newCommandId();
    await node.resume({
      id: refused,
      name: "refuse",
      payload: new Uint8Array(0),
      sinceMs: Date.now(),
    });
    expect(await node.outcome(refused)).toMatchObject({
      state: "rejected",
      code: "refused",
      message: "always",
    });
    expect((await node.outcome(newCommandId())).state).toBe("unknown");
  });

  test("takes a command's result, again on a resend and read back", async () => {
    const { node } = await device();
    const counter = unique("mint");
    const p = {
      id: newCommandId(),
      name: "mint",
      payload: text.encode(counter),
      sinceMs: Date.now(),
    };
    const want = text.encode(`minted ${counter} 1`);
    expect(await node.resume(p)).toEqual({ accepted: true, result: want });
    // The same id again: the recorded result, the handler not run again.
    expect(await node.resume({ ...p, sinceMs: Date.now() })).toEqual({
      accepted: true,
      result: want,
    });
    const got = await node.outcome(p.id);
    expect(got.state === "accepted" && got.result).toEqual(want);
  });

  test("reports rejections and failures", async () => {
    const { node } = await device();
    expect(await node.command("refuse")).toEqual({
      accepted: false,
      code: "refused",
      message: "always",
    });
    await expect(node.command("fail")).rejects.toMatchObject({ code: "internal" });
    expect(await node.command("nothing")).toMatchObject({
      accepted: false,
      code: "unknown_command",
    });
  });

  test("close rejects pending commands", async () => {
    const d = await device();
    const nowhere = d.state.node(new Uint8Array(32).fill(4));
    const pending = nowhere.command("put", payload("x", "y", "z"));
    nowhere.close();
    await expect(pending).rejects.toBeInstanceOf(Stopped);
    expect(nowhere.state).toBe("closed");
  });

  test("opens a channel: messages both ways, ends when both sides do", async () => {
    const { node } = await device();
    const ch = await node.openChannel("echo", text.encode("hello"));
    expect(decode((await ch.recv())!)).toBe("hello");
    await ch.send(text.encode("one"));
    await ch.send(text.encode("two"));
    expect(decode((await ch.recv())!)).toBe("ONE");
    expect(decode((await ch.recv())!)).toBe("TWO");
    await ch.close();
    expect(await ch.recv()).toBeNull();
  });

  test("a channel the Node refuses ends with its code", async () => {
    const { node } = await device();
    const refused = await node.openChannel("echo", text.encode("refuse"));
    await expect(refused.recv()).rejects.toMatchObject({ code: "refused" });
    await expect(node.openChannel("nothing", new Uint8Array())).rejects.toMatchObject({
      code: "not_found",
    });
  });

  test("requests go through a route's cap and admission, read up to their payload first", async () => {
    // keywire-peer's "admitted" routes take at most 16 bytes, and their
    // Admit refuses a declared length of 13 (state.go).
    const { node } = await device();
    await connected(node);
    const at = new Uint8Array(16).fill(97);
    const past = new Uint8Array(17).fill(97);
    const refused = { code: "over_quota", message: "keywire: state over_quota: declared 13" };
    expect(await node.query("admitted", at)).toEqual(at);
    expect((await node.query("admitted", new Uint8Array(0))).length).toBe(0);
    await expect(node.query("admitted", past)).rejects.toMatchObject({ code: "too_large" });
    await expect(node.query("admitted", new Uint8Array(13))).rejects.toMatchObject(refused);
    const ch = await node.openChannel("admitted", at);
    expect(await ch.recv()).toEqual(at);
    await ch.close();
    const empty = await node.openChannel("admitted", new Uint8Array(0));
    expect((await empty.recv())?.length).toBe(0);
    await empty.close();
    await expect(node.openChannel("admitted", past)).rejects.toMatchObject({ code: "too_large" });
    await expect(node.openChannel("admitted", new Uint8Array(13))).rejects.toMatchObject(refused);
    expect(await node.command("admitted", at)).toEqual({
      accepted: true,
      result: new Uint8Array(),
    });
    expect(await node.command("admitted")).toEqual({ accepted: true, result: new Uint8Array() });
    await expect(node.command("admitted", past)).rejects.toMatchObject({ code: "too_large" });
    await expect(node.command("admitted", new Uint8Array(13))).rejects.toMatchObject(refused);
    // Every admission is released once its handler returned.
    const deadline = Date.now() + 10_000;
    for (;;) {
      const [admitted, released, held] = fromText
        .decode(await node.query("admissions", new Uint8Array(0)))
        .split(" ");
      if (admitted === released && held === "0") break;
      if (Date.now() > deadline) throw new Error("admissions not released");
      await new Promise((r) => setTimeout(r, 20));
    }
  });

  test("tells of the Node's outcome window", async () => {
    const { node } = await device();
    await connected(node);
    const info = node.info()!;
    expect(info.outcomeEpoch.length).toBe(16);
    expect(info.outcomeAgeMs).toBe(7 * 86_400_000);
    expect(info.maxOutcomes).toBe(100_000);
  });
});

describe("feeds of a Go Node", () => {
  // follow records a feed subscription's entries since its last reset.
  function follow(node: Remote, feed: string, from?: FeedCursor, onEntries?: () => void) {
    const got = {
      entries: [] as FeedEntry[],
      resets: [] as Uint8Array[],
      missed: [] as bigint[],
    };
    const sub = node.feed(
      feed,
      {
        reset: (epoch) => {
          got.resets.push(epoch);
          got.entries.length = 0;
        },
        entries: (entries, _cursor, { missed }) => {
          if (missed > 0n) got.missed.push(missed);
          got.entries.push(...entries);
          if (entries.length > 0) onEntries?.();
        },
      },
      from ? { from } : {},
    );
    const texts = () => got.entries.map((e) => fromText.decode(e.data));
    return { sub, got, texts };
  }
  const seqs = (es: FeedEntry[]) => es.map((e) => e.seq);

  test("follows a feed: entries pushed with seq and time, resumed from the cursor after the link drops", async () => {
    const d = await device();
    await connected(d.node);
    const feed = unique("feed");
    const t0 = Date.now();
    await d.node.command("feed-append", payload(feed, "a", "b"));
    const { sub, got, texts } = follow(d.node, feed);
    await until(() => got.entries.length === 2, "the feed");
    expect(texts()).toEqual(["a", "b"]);
    expect(seqs(got.entries)).toEqual([1n, 2n]);
    for (const e of got.entries) {
      expect(e.timeMs).toBeGreaterThanOrEqual(t0 - 5_000);
      expect(e.timeMs).toBeLessThanOrEqual(Date.now() + 5_000);
    }
    await d.node.command("feed-append", payload(feed, "c"));
    await until(() => got.entries.length === 3, "a pushed entry");
    expect(sub.cursor?.seq).toBe(3n);
    d.drop();
    await d.node.command("feed-append", payload(feed, "d", "e"));
    await until(() => got.entries.length === 5, "entries after the link came back");
    expect(texts()).toEqual(["a", "b", "c", "d", "e"]);
    expect(seqs(got.entries)).toEqual([1n, 2n, 3n, 4n, 5n]);
    expect(got.resets).toHaveLength(1);
    expect(got.missed).toEqual([]);
    expect(sub.cursor).toEqual({ epoch: got.resets[0], seq: 5n });
  });

  test("a reader fallen below the floor is told what it missed, and gets the entries from the start", async () => {
    const d = await device();
    const feed = unique("feed");
    await d.node.command("feed-append", payload(feed, "0", "1"));
    const first = follow(d.node, feed);
    await until(() => first.sub.cursor?.seq === 2n, "the feed");
    const cursor = first.sub.cursor!;
    first.sub.close();
    // The Node keeps the last 5: 6 to 10 of 10.
    await d.node.command("feed-append", payload(feed, ..."23456789"));
    const later = follow(d.node, feed, cursor);
    await until(() => later.got.entries.length === 5, "the entries kept");
    expect(later.got.missed).toEqual([3n]);
    expect(later.got.resets).toEqual([]);
    expect(seqs(later.got.entries)).toEqual([6n, 7n, 8n, 9n, 10n]);
    expect(later.texts()).toEqual(["5", "6", "7", "8", "9"]);
  });

  test("entries the Node's filter withholds never come; the cursor passes them", async () => {
    const d = await device();
    const feed = unique("feed");
    await d.node.command("feed-append", payload(feed, "a", "hidden:1", "b"));
    const { sub, got, texts } = follow(d.node, feed);
    await until(() => sub.cursor?.seq === 3n, "the feed");
    expect(texts()).toEqual(["a", "b"]);
    expect(seqs(got.entries)).toEqual([1n, 3n]);
    await d.node.command("feed-append", payload(feed, "hidden:2"));
    await d.node.command("feed-append", payload(feed, "c"));
    await until(() => got.entries.length === 3, "the entry after one withheld");
    expect(seqs(got.entries)).toEqual([1n, 3n, 5n]);
    expect(texts().some((t) => t.startsWith("hidden:"))).toBe(false);
    expect(sub.cursor?.seq).toBe(5n);
    // A read withholds them too.
    const read = await d.node.readFeed(feed, undefined, 5);
    expect(read.entries.map((e) => fromText.decode(e.data))).toEqual(["a", "b", "c"]);
    expect(read.cursor.seq).toBe(5n);
  });

  test("reads a feed once, page by page from a cursor", async () => {
    const d = await device();
    await connected(d.node);
    const feed = unique("feed");
    await d.node.command("feed-append", payload(feed, "a", "b", "c"));
    const first = await d.node.readFeed(feed, undefined, 2);
    expect(first).toMatchObject({ reset: true, missed: 0n, synced: false });
    expect(seqs(first.entries)).toEqual([1n, 2n]);
    expect(first.cursor.seq).toBe(2n);
    const next = await d.node.readFeed(feed, first.cursor, 2);
    expect(next).toMatchObject({ reset: false, missed: 0n, synced: true });
    expect(next.entries.map((e) => fromText.decode(e.data))).toEqual(["c"]);
    expect(next.cursor).toEqual({ epoch: first.cursor.epoch, seq: 3n });
    // Another epoch starts over.
    const other = await d.node.readFeed(feed, { epoch: new Uint8Array(16), seq: 2n }, 5);
    expect(other.reset).toBe(true);
    expect(seqs(other.entries)).toEqual([1n, 2n, 3n]);
  });

  test("a feed dropped resets its readers, written again under a new epoch", async () => {
    const d = await device();
    const feed = unique("feed");
    await d.node.command("feed-append", payload(feed, "a", "b"));
    const { sub, got, texts } = follow(d.node, feed);
    await until(() => got.entries.length === 2, "the feed");
    const epoch = sub.cursor!.epoch;
    await d.node.command("feed-drop", text.encode(feed));
    await until(() => got.resets.length >= 2, "the reset");
    await d.node.command("feed-append", payload(feed, "z"));
    await until(() => texts().join() === "z", "the feed written again");
    expect(seqs(got.entries)).toEqual([1n]);
    expect(hexOf(sub.cursor!.epoch)).not.toBe(hexOf(epoch));
    expect(got.missed).toEqual([]);
  });

  test("a subscriber that takes no batch for the Node's FeedStall is cut off and resumes from its cursor", async () => {
    const d = await device();
    const feed = unique("feed");
    // Five entries of 480 KB, one a batch: far past the stream's window
    // while the subscriber takes none.
    const big = (i: number) => `${i}:`.padEnd(480_000, "x");
    for (let i = 0; i < 5; i++) await d.node.command("feed-append", payload(feed, big(i)));
    let blocked = false;
    const { sub, got } = follow(d.node, feed, undefined, () => {
      if (blocked) return;
      blocked = true;
      // Hold the thread past FeedStall (2 s): nothing is read meanwhile.
      const end = Date.now() + 4_000;
      while (Date.now() < end);
    });
    await until(() => got.entries.length === 5, "every entry", 20_000);
    expect(sub.stalls).toBeGreaterThan(0);
    expect(seqs(got.entries)).toEqual([1n, 2n, 3n, 4n, 5n]);
    expect(got.entries.map((e) => fromText.decode(e.data))).toEqual([0, 1, 2, 3, 4].map(big));
    expect(got.resets).toHaveLength(1);
    expect(got.missed).toEqual([]);
    expect(sub.error).toBeUndefined();
  }, 30_000);
});

describe("two Go Nodes of one Network", () => {
  test("keep identical row ids and commands isolated across reconnects", async () => {
    const d = await device();
    const nodes = [d.node, d.state.node(forwardKey)];
    const coll = unique("multi");
    const mirrors = nodes.map((n) => n.mirror(coll));
    await Promise.all(nodes.map((n, i) => n.command("put", payload(coll, "same", `node-${i}`))));
    await until(
      () => mirrors.map((m) => decode(m.get("same")?.data)).join() === "node-0,node-1",
      "each Node's own row",
      20_000,
    );
    d.drop();
    await nodes[0]!.command("put", payload(coll, "same", "entry-updated"));
    await nodes[1]!.command("put", payload(coll, "same", "remote-updated"));
    await until(
      () =>
        mirrors.map((m) => decode(m.get("same")?.data)).join() === "entry-updated,remote-updated",
      "each Node's update",
      20_000,
    );
  }, 30_000);
});

describe("a shared collection through a Go Node", () => {
  test("a Go-opened traced sync delivers the Go replica's writes", async () => {
    // A fresh key keeps this peer's count independent of previous tests.
    const index = devices.length;
    devices.push(await paired("Traced State device"));
    const d = await device(index);
    await connected(d.node);
    const peer = text.encode(hexOf(devices[index]!.keypair.publicKey));
    const completed = async () => {
      const count = fromText.decode(await d.node.query("trace-syncs", peer));
      expect(count).toMatch(/^[0-9]+$/);
      return Number(count);
    };
    const before = await completed();
    const id = unique("traced-sync");
    expect(await d.node.command("put", payload("shared", id, "from-go"))).toEqual({
      accepted: true,
      result: new Uint8Array(),
    });
    await until(() => decode(d.state.get("shared", id)?.data) === "from-go", "the Go row");
    // Convergence alone could come from a TypeScript-opened exchange.
    // This counter only advances when Go's traced opener completes a sync
    // successfully with this particular TypeScript peer.
    await expect.poll(completed, { timeout: 10_000 }).toBeGreaterThan(before);
    expect(decode(d.state.get("shared", id)?.data)).toBe("from-go");
  }, 30_000);

  test("two TypeScript devices share it, each a Client with the State's extension", async () => {
    const a = await device(0);
    const b = await device(1);
    const id = `interop/${crypto.randomUUID()}`;
    await a.state.update((tx) => tx.put("shared", id, text.encode("dark")));
    await until(() => decode(b.state.get("shared", id)?.data) === "dark", "the row at B");
    // The Go Node holds its own replica, not only a relay of the rows.
    // The devices may also sync with each other directly, so the Node's
    // replica is waited for, not assumed.
    const atNode = async (want: string) => {
      const deadline = Date.now() + 10_000;
      for (;;) {
        const got = fromText.decode(await a.node.query("shared-get", text.encode(id)));
        if (got === want || Date.now() > deadline) return got;
        await new Promise((r) => setTimeout(r, 20));
      }
    };
    expect(await atNode("live:dark")).toBe("live:dark");
    // A value past 64 KiB travels when both sides allow it.
    const large = new Uint8Array(200 << 10).map((_, i) => i % 251);
    await a.state.update((tx) => tx.put("shared", `${id}/large`, large));
    await until(() => b.state.get("shared", `${id}/large`)?.data.length === large.length, "large");
    expect(b.state.get("shared", `${id}/large`)?.data).toEqual(large);
    await b.state.update((tx) => tx.delete("shared", id));
    await until(() => {
      const r = a.state.get("shared", id);
      return r === undefined || r.deleted;
    }, "the deletion at A");
    expect(await atNode("absent")).toBe("absent");
    expect(a.state.synced("shared")).toBe(true);
  }, 30_000);

  test("the service is the application's, 16 to 255", async () => {
    for (const service of [0, 15, 256, 16.5])
      await expect(State.open({ collections: [], service }), String(service)).rejects.toThrow(
        RangeError,
      );
    const st = await State.open({ collections: [], service: 200 });
    expect(st.extension().service).toBe(200);
    await st.close();
  });
});

describe("compatibility with the Go Node (spec/state.md, 5.6)", () => {
  // A length-delimited field; lengths here stay under 2^14.
  const field = (num: number, b: Uint8Array): Uint8Array => {
    const len = b.length < 128 ? [b.length] : [(b.length & 127) | 128, b.length >> 7];
    return new Uint8Array([num * 8 + 2, ...len, ...b]);
  };
  // A trailer of exactly n bytes: one undeclared field 9.
  const trailer = (n: number): Uint8Array => {
    for (let l = n - 2; l >= 0; l--) {
      const f = field(9, new Uint8Array(l));
      if (f.length === n) return f;
    }
    throw new Error(String(n));
  };
  const framed = (body: number, ...fields: Uint8Array[]): Uint8Array<ArrayBuffer> => {
    const inner = new Uint8Array(fields.flatMap((f) => [...f]));
    const m = new Uint8Array([0x08, VERSION, ...field(body, inner)]);
    const out = new Uint8Array(4 + m.length);
    new DataView(out.buffer).setUint32(0, m.length);
    out.set(m, 4);
    return out;
  };
  const ask = async (d: Awaited<ReturnType<typeof device>>, frame: Uint8Array<ArrayBuffer>) => {
    const st = await d.client.openExtensionStream(nodeKey, DEFAULT_SERVICE);
    const conv = new Conv(st, 1 << 20, closedForm(stateLimits()));
    await st.write(frame);
    try {
      return await conv.recv();
    } finally {
      st.reset(0);
    }
  };
  test("the Node skips undeclared fields and takes a trailer of MAX_TRAILER bytes", async () => {
    const d = await device();
    await connected(d.node);
    const text = new TextEncoder();
    // An undeclared field in an info request.
    const info = await ask(d, framed(2, new Uint8Array([0x08, 0x01])));
    expect(info?.body.case).toBe("infoResult");
    // A query's trailer, at its bound, after its args and after none.
    const args = text.encode("ab");
    const name = field(1, text.encode("admitted"));
    const answer = await ask(d, framed(7, name, field(2, args), trailer(MAX_TRAILER)));
    expect(answer?.body.case).toBe("queryResult");
    expect(answer?.body.value).toMatchObject({ data: args });
    const empty = await ask(d, framed(7, name, trailer(40)));
    expect(empty?.body.case).toBe("queryResult");
    // One byte past the bound is refused.
    await expect(
      ask(d, framed(7, name, field(2, args), trailer(MAX_TRAILER + 1))),
    ).rejects.toThrow();
    // Refused by its Admit (a declared length of 13) or its cap (16) with
    // only its head sent: neither its args nor its trailer is read.
    for (const [size, code] of [
      [13, "over_quota"],
      [17, "too_large"],
    ] as const) {
      const whole = framed(7, name, field(2, new Uint8Array(size)), trailer(MAX_TRAILER));
      const head = whole.subarray(0, whole.length - size - MAX_TRAILER);
      const refused = await ask(d, head);
      expect(refused?.body.case, code).toBe("failure");
      expect(refused?.body.value, code).toMatchObject({ code });
    }
  }, 30_000);
});

describe("Client.openExtensionStream to the Go Node", () => {
  test("opens the State's service over the Client's best connection, and the Node answers", async () => {
    const d = await device();
    await connected(d.node);
    const ask = async () => {
      const st = await d.client.openExtensionStream(nodeKey, DEFAULT_SERVICE);
      expect(st.peer).toEqual(nodeKey);
      const conv = new Conv(st, 1 << 20, closedForm(stateLimits()));
      await conv.send({ case: "info", value: {} });
      const answer = await conv.recv();
      expect(answer?.body.case).toBe("infoResult");
      st.reset(0);
    };
    await ask();
    // After its connections end, the next stream connects again.
    d.drop();
    await ask();
    // A service the Client runs no extension of is refused before any
    // connection is chosen.
    await expect(d.client.openExtensionStream(nodeKey, 200)).rejects.toMatchObject({
      code: "not-extension",
    });
  }, 30_000);
});
