// A Node for tests of the TypeScript client: it serves owned collections,
// commands, logs, queries, blobs and channels over the state wire, as Go's
// state package does, simply.

import { create } from "@bufbuild/protobuf";
import type { StreamOptions } from "../conn.ts";
import type { ExtensionLink } from "../extension.ts";
import type { Envelope, ReadFeed, SubscribeFeed } from "../gen/keywire/state/v1/state_pb.ts";
import { EnvelopeSchema } from "../gen/keywire/state/v1/state_pb.ts";
import type { GuestConn } from "../guest-conn.ts";
import type { Compression } from "../mux/codec.ts";
import type { Session } from "../mux/session.ts";
import type { Stream } from "../mux/stream.ts";
import { testPair } from "../mux/test-pair.ts";
import { stateLimits } from "./limits.ts";
import { type Body, CODE_INVALID, Conv, closedForm, encodeEnvelope } from "./wire.ts";

const sha256 = async (b: Uint8Array): Promise<Uint8Array> =>
  new Uint8Array(await crypto.subtle.digest("SHA-256", b as Uint8Array<ArrayBuffer>));

// hashList is the hash list and digest of data at chunk.
export async function hashList(
  data: Uint8Array,
  chunk: number,
): Promise<{ hashes: Uint8Array; digest: Uint8Array }> {
  const n = Math.ceil(data.length / chunk);
  const hashes = new Uint8Array(32 * n);
  for (let i = 0; i < n; i++)
    hashes.set(await sha256(data.subarray(i * chunk, (i + 1) * chunk)), 32 * i);
  return { hashes, digest: await sha256(hashes) };
}

const closed = closedForm(stateLimits({ pageEntries: 65536 }));
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const random16 = () => crypto.getRandomValues(new Uint8Array(16));

interface HeldRow {
  version: bigint;
  data: Uint8Array;
  deleted: boolean;
}

// An accepted outcome's result is sent as it is; none sends none, as a
// Node before results did.
type Outcome =
  | { accepted: true; result?: Uint8Array }
  | { accepted: false; code: string; message: string };
// A handler's Failure is answered and not recorded, as Go's busy and
// internal are.
type Handled = Outcome | { failure: string };

export class TestNode {
  readonly key: Uint8Array<ArrayBuffer>;
  epoch = random16();
  outcomeEpoch = random16();
  outcomeAgeMs = 7 * 86_400_000;
  frameBound = 500_000;
  seq = 0n;
  readonly rows = new Map<string, Map<string, HeldRow>>();
  readonly outcomes = new Map<string, Outcome>();
  readonly commands = new Map<string, (payload: Uint8Array) => Promise<Handled> | Handled>();
  readonly logs = new Map<string, { epoch: Uint8Array; start: number; entries: Uint8Array[] }>();
  readonly blobs = new Map<string, Uint8Array>();
  // chunkSize is the Node's blob chunk size.
  chunkSize = 1 << 20;
  // blobHook, if set, answers every blob read once its request is
  // checked, sending what it likes.
  blobHook?: ((c: Conv, blob: Uint8Array, from: number) => Promise<void>) | undefined;
  // cutAfter, if set, has the next blob read or write end its link after
  // that many chunks.
  cutAfter?: number | undefined;
  // uploads are blob writes cut off, by size and digest: what they hold.
  readonly uploads = new Map<string, { data: Uint8Array; held: number }>();
  // chunksTaken counts the chunks blob writes sent; writeRequests the
  // blob writes asked.
  chunksTaken = 0;
  writeRequests = 0;
  // sinkMax bounds the blobs written; discard, if set, keeps none of
  // their bytes.
  sinkMax = 1 << 20;
  discard = false;
  // refuseVersion, if set, answers every request as a Node of version 2.
  refuseVersion = false;
  // noFeeds, if set, has the Node know no feeds, as one that predates
  // them: a feed request is malformed to it, its stream reset with code 0.
  noFeeds = false;
  // feedHook, if set, answers every feed request once received, sending
  // what it likes; without it a feed is not_found.
  feedHook?:
    | ((
        c: Conv,
        req:
          | { case: "subscribeFeed"; value: SubscribeFeed }
          | { case: "readFeed"; value: ReadFeed },
      ) => Promise<void>)
    | undefined;
  // queries answer, before the built-in upper, with data or a Failure code.
  readonly queries = new Map<
    string,
    (args: Uint8Array) => Promise<Uint8Array | { failure: string }>
  >();
  // subscribeHook, if set, answers every subscription in place of the
  // rows held, sending what it likes.
  subscribeHook?: (
    send: (b: {
      reset: boolean;
      rows: { id: string; version: bigint; data: Uint8Array; deleted: boolean }[];
      cursor: { epoch: Uint8Array; seq: bigint };
      synced: boolean;
    }) => Promise<void>,
  ) => Promise<void>;
  // serveAtMost, if set, bounds the streams the Node serves at once on a
  // link, refusing the rest with code 1, as a Node's ExtensionStreams.
  serveAtMost?: number | undefined;
  // refused counts the streams refused so.
  refused = 0;
  // answer, if false, has commands run but go unanswered.
  answer = true;
  // resetCommands, while above 0, has that many commands run, their
  // outcomes recorded, and their streams reset with code 1 in place of
  // the answer, as a Node does with an outcome it cannot tell.
  resetCommands = 0;
  // channelGate, if set, holds every channel open, once received, until it
  // resolves; channelsReset counts those the client reset meanwhile or
  // after.
  channelGate?: Promise<void> | undefined;
  channelsReset = 0;
  // unanswered counts command streams held open unanswered.
  unanswered = 0;
  ran = 0;
  // served records each request served: its case, and whether the
  // stream asked for compression.
  readonly served: { request: string; compressed: boolean }[] = [];
  readonly #wakers = new Set<() => void>();
  readonly #sessions: Session[] = [];
  #links: { link: ExtensionLink; end: () => void }[] = [];

  constructor() {
    this.key = new Uint8Array(32).fill(0xaa);
    this.commands.set("put", (p) => {
      const [c, id, v] = new TextDecoder().decode(p).split("\0");
      this.put(c!, id!, v!);
      return { accepted: true };
    });
    this.commands.set("refuse", () => ({ accepted: false, code: "refused", message: "always" }));
  }

  put(collection: string, id: string, v: string | Uint8Array): void {
    let m = this.rows.get(collection);
    if (!m) {
      m = new Map();
      this.rows.set(collection, m);
    }
    const data = typeof v === "string" ? new TextEncoder().encode(v) : v;
    m.set(id, { version: ++this.seq, data, deleted: false });
    this.#wake();
  }

  delete(collection: string, id: string): void {
    const r = this.rows.get(collection)?.get(id);
    if (!r) return;
    r.version = ++this.seq;
    r.deleted = true;
    r.data = new Uint8Array(0);
    this.#wake();
  }

  append(log: string, ...entries: string[]): void {
    let l = this.logs.get(log);
    if (!l) {
      l = { epoch: random16(), start: 0, entries: [] };
      this.logs.set(log, l);
    }
    l.entries.push(...entries.map((e) => new TextEncoder().encode(e)));
    this.#wake();
  }

  // restart is the Node starting over: a new store epoch, as one restored.
  restart(): void {
    this.epoch = random16();
    this.drop();
  }

  #wake(): void {
    for (const w of [...this.#wakers]) w();
  }

  #wait(): Promise<void> {
    return new Promise((resolve) => {
      const w = () => {
        this.#wakers.delete(w);
        resolve();
      };
      this.#wakers.add(w);
    });
  }

  // link connects the Node to ext, whose device holds role local, telling
  // it as its Client would.
  link(
    ext: { connected?: (l: ExtensionLink) => void; ended?: (l: ExtensionLink) => void },
    local: "owner" | "member" = "member",
    compression?: Compression,
  ): () => void {
    // With compression, the link is a connection whose devices both state
    // the feature: streams carry a service and an encoding byte.
    const [sa, sb] = testPair({
      maxStreams: 64,
      acceptBacklog: 32,
      ...(compression && { serviceTimeoutMs: 5_000, compression }),
    });
    this.#sessions.push(sb);
    let up = true;
    let serving = 0;
    const link: ExtensionLink = {
      peer: this.key,
      dialer: true,
      roles: () => (up ? { local, remote: "owner" } : undefined),
      openStream: (o?: StreamOptions) =>
        compression ? sa.openServiceStream(0, o?.compress === true) : sa.openStream(),
    };
    void (async () => {
      for (;;) {
        let st: Stream;
        try {
          st = await sb.acceptStream();
        } catch {
          return;
        }
        if (this.serveAtMost !== undefined && serving >= this.serveAtMost) {
          this.refused++;
          st.reset(1);
          continue;
        }
        serving++;
        st.onRemoved(() => serving--);
        void this.serve(st).catch(() => st.reset(0));
      }
    })();
    const end = () => {
      if (!up) return;
      up = false;
      ext.ended?.(link);
      sa.close();
      sb.close();
    };
    this.#links.push({ link, end });
    ext.connected?.(link);
    return end;
  }

  // guestConn is a guest's connection to the Node, as State.guest's
  // connect gives it, served as link serves a member's.
  // Its goesOverdue has it fall silent past its idle timeout while it
  // carries a kept stream.
  guestConn(): GuestConn & { goesOverdue(): void } {
    const [sa, sb] = testPair({ maxStreams: 64, acceptBacklog: 32 });
    this.#sessions.push(sb);
    const ended = Promise.withResolvers<Error | undefined>();
    void (async () => {
      for (;;) {
        let st: Stream;
        try {
          st = await sb.acceptStream();
        } catch {
          return;
        }
        void this.serve(st).catch(() => st.reset(0));
      }
    })();
    const end = () => {
      sa.close();
      sb.close();
      ended.resolve(undefined);
    };
    this.#links.push({ link: { peer: this.key } as ExtensionLink, end });
    const conn = {
      peer: this.key,
      openExtensionStream: () => sa.openStream(),
      closed: ended.promise,
      close: end,
      overdue: false,
      told: [] as (() => void)[],
      onOverdue: (f: () => void) => conn.told.push(f),
      goesOverdue: () => {
        conn.overdue = true;
        for (const f of conn.told) f();
      },
      goAway: () => {},
    };
    return conn as unknown as GuestConn & { goesOverdue(): void };
  }

  // streams counts the open streams of each link's session.
  streams(): number[] {
    return this.#sessions.map((s) => s.streams);
  }

  // drop ends every link.
  drop(): void {
    const links = this.#links;
    this.#links = [];
    for (const l of links) l.end();
  }

  async serve(st: Stream): Promise<void> {
    const c = new Conv(st, this.frameBound, closed);
    if (this.refuseVersion) {
      await c.raw();
      await st.write(
        encodeEnvelope(
          create(EnvelopeSchema, {
            version: 2,
            body: {
              case: "failure",
              value: { code: "version", message: "this State speaks version 2", supported: [2] },
            },
          }),
        ),
      );
      await st.closeWrite();
      return;
    }
    const env = await c.recv();
    if (!env) return;
    this.served.push({ request: env.body.case ?? "", compressed: st.compressed });
    const fail = async (code: string, message: string) => {
      await c.send({ case: "failure", value: { code, message } });
      await st.closeWrite();
    };
    const b = env.body;
    switch (b.case) {
      case "info":
        await c.send({
          case: "infoResult",
          value: {
            versions: [1],
            frameBound: BigInt(this.frameBound),
            outcomeEpoch: this.outcomeEpoch,
            outcomeAgeMs: BigInt(this.outcomeAgeMs),
            maxOutcomes: 100n,
            maxName: 256n,
            maxValue: 1n << 19n,
            maxPayload: 1n << 19n,
            pageEntries: 1024n,
            pageBytes: 1n << 18n,
            maxQueryArgs: 1n << 16n,
            maxQueryResult: 1n << 19n,
            maxChannelMessage: 1n << 19n,
            maxBlob: 1n << 25n,
            chunkSize: BigInt(this.chunkSize),
          },
        });
        await st.closeWrite();
        return;
      case "subscribe":
        return this.#subscribe(c, b.value.collection, b.value.cursor);
      case "command": {
        const id = hex(b.value.id);
        let o = this.outcomes.get(id);
        if (!o) {
          const h = this.commands.get(b.value.name);
          if (!h) return fail("not_found", "no such command");
          this.ran++;
          const got = await h(b.value.payload);
          if ("failure" in got) return fail(got.failure, "not recorded");
          o = got;
          this.outcomes.set(id, o);
        }
        if (this.resetCommands > 0) {
          this.resetCommands--;
          st.reset(1);
          return;
        }
        if (!this.answer) {
          // Unanswered until the client gives up on the stream.
          this.unanswered++;
          try {
            await c.recv();
          } catch {
          } finally {
            this.unanswered--;
          }
          return;
        }
        await c.send({
          case: "commandResult",
          value: {
            outcome: o.accepted
              ? { case: "accepted", value: { result: o.result ?? new Uint8Array(0) } }
              : { case: "rejected", value: { code: o.code, message: o.message } },
          },
        });
        await st.closeWrite();
        return;
      }
      case "readOutcome": {
        const o = this.outcomes.get(hex(b.value.id));
        const digest = new Uint8Array(32).fill(0xdd);
        await c.send({
          case: "outcomeResult",
          value: {
            outcomeEpoch: this.outcomeEpoch,
            digest: o ? digest : new Uint8Array(0),
            outcome: !o
              ? { case: "unknown", value: {} }
              : o.accepted
                ? { case: "accepted", value: { result: o.result ?? new Uint8Array(0) } }
                : { case: "rejected", value: { code: o.code, message: o.message } },
          },
        });
        await st.closeWrite();
        return;
      }
      case "subscribeFeed":
      case "readFeed":
        if (this.noFeeds) return st.reset(CODE_INVALID);
        if (!this.feedHook) return fail("not_found", "no such feed");
        return this.feedHook(c, b);
      case "subscribeLog":
        return this.#log(c, b.value.log, b.value.epoch, b.value.offset, b.value.tail);
      case "readLog": {
        const l = this.logs.get(b.value.log);
        if (!l || hex(l.epoch) !== hex(b.value.epoch)) return fail("stale", "another epoch");
        const before = Number(b.value.before);
        const from = Math.max(l.start, before - Number(b.value.limit));
        await c.send({
          case: "log",
          value: { epoch: l.epoch, offset: BigInt(from), entries: l.entries.slice(from, before) },
        });
        await st.closeWrite();
        return;
      }
      case "query": {
        const q = this.queries.get(b.value.name);
        if (q) {
          const got = await q(b.value.args);
          if ("failure" in got) return fail(got.failure, "the query's");
          await c.send({ case: "queryResult", value: { data: got } });
          await st.closeWrite();
          return;
        }
        if (b.value.name !== "upper")
          return fail(b.value.name === "busy" ? "busy" : "not_found", "no such query");
        if (b.value.args.length === 0) return fail("invalid", "no args");
        const s = new TextDecoder().decode(b.value.args).toUpperCase();
        await c.send({ case: "queryResult", value: { data: new TextEncoder().encode(s) } });
        await st.closeWrite();
        return;
      }
      case "readBlob":
        return this.#readBlob(c, b.value, fail);
      case "writeBlob":
        return this.#writeBlob(c, b.value, fail);
      case "openChannel": {
        if (b.value.name !== "echo") return fail("not_found", "no such channel");
        if (this.channelGate) await this.channelGate;
        if (new TextDecoder().decode(b.value.payload) === "refuse") {
          await c.send({ case: "channelOpened", value: {} });
          return fail("refused", "as asked");
        }
        try {
          await c.send({ case: "channelOpened", value: {} });
          await c.send({ case: "channelMessage", value: { data: b.value.payload } });
          for (let m = await c.recv(); m; m = await c.recv()) {
            if (m.body.case !== "channelMessage") throw new Error("bad message");
            const s = new TextDecoder().decode(m.body.value.data).toUpperCase();
            await c.send({ case: "channelMessage", value: { data: new TextEncoder().encode(s) } });
          }
        } catch (e) {
          this.channelsReset++;
          throw e;
        }
        await st.closeWrite();
        return;
      }
    }
    await fail("bad_request", "not served here");
  }

  // cut ends every link once n chunks have gone, if cutAfter says so.
  #cutAt(n: number): boolean {
    if (this.cutAfter === undefined || n < this.cutAfter) return false;
    this.cutAfter = undefined;
    this.drop();
    return true;
  }

  async #readBlob(
    c: Conv,
    req: { name: string; variant: Uint8Array; from: bigint; chunkSize: bigint; digest: Uint8Array },
    fail: (code: string, message: string) => Promise<void>,
  ): Promise<void> {
    const kept = this.blobs.get(req.name);
    if (!kept) return fail("not_found", "no such blob");
    if (req.chunkSize !== BigInt(this.chunkSize)) return fail("chunk_size", "another chunk size");
    // A variant is the application's: this Node appends it.
    const blob = req.variant.length ? Uint8Array.from([...kept, ...req.variant]) : kept;
    const chunk = this.chunkSize;
    const { hashes, digest } = await hashList(blob, chunk);
    if (req.digest.length === 32 && hex(req.digest) !== hex(digest))
      return fail("changed", "the blob is no longer the one resumed");
    const from = Number(req.from);
    if (this.blobHook) return this.blobHook(c, blob, from);
    await c.send({ case: "blobHead", value: { size: BigInt(blob.length), digest } });
    for (let i = 0; i < hashes.length; i += 32 * 1024)
      await c.send({ case: "blobHashes", value: { hashes: hashes.subarray(i, i + 32 * 1024) } });
    let sent = 0;
    for (let at = from; at < blob.length; at += chunk) {
      if (this.#cutAt(sent)) return;
      const data = blob.subarray(at, Math.min(at + chunk, blob.length));
      for (let p = 0; p < data.length; p += 1 << 18)
        await c.send({ case: "blob", value: { data: data.subarray(p, p + (1 << 18)) } });
      sent++;
    }
    await c.stream.closeWrite();
  }

  async #writeBlob(
    c: Conv,
    req: { prefix: string; size: bigint; chunkSize: bigint; digest: Uint8Array },
    fail: (code: string, message: string) => Promise<void>,
  ): Promise<void> {
    this.writeRequests++;
    if (!req.prefix.startsWith("kept/")) return fail("forbidden", "no sink");
    if (req.size > BigInt(this.sinkMax)) return fail("too_large", "past the sink's MaxBlob");
    if (req.chunkSize !== BigInt(this.chunkSize)) return fail("chunk_size", "another chunk size");
    const size = Number(req.size);
    const chunk = this.chunkSize;
    const key = `${size}-${hex(req.digest)}`;
    let up = this.uploads.get(key);
    if (!up) {
      up = { data: new Uint8Array(this.discard ? 0 : size), held: 0 };
      this.uploads.set(key, up);
    }
    await c.send({ case: "blobReady", value: { held: BigInt(up.held) } });
    const n = Math.ceil(size / chunk);
    const hashes = new Uint8Array(32 * n);
    for (let got = 0; got < 32 * n; ) {
      const m = await c.recv();
      if (!m) return fail("short", "ended early");
      if (m.body.case !== "blobHashes") throw new Error("not a hash page");
      hashes.set(m.body.value.hashes, got);
      got += m.body.value.hashes.length;
    }
    if (hex(await sha256(hashes)) !== hex(req.digest)) return fail("digest", "not the digest");
    let sent = 0;
    for (let i = Math.ceil(up.held / chunk); i < n; i++) {
      const want = Math.min(chunk, size - i * chunk);
      const buf = new Uint8Array(want);
      for (let at = 0; at < want; ) {
        const m = await c.recv();
        if (!m) return fail("short", "ended early");
        if (m.body.case !== "blob") throw new Error("not a blob page");
        buf.set(m.body.value.data, at);
        at += m.body.value.data.length;
      }
      if (hex(await sha256(buf)) !== hex(hashes.subarray(32 * i, 32 * i + 32)))
        return fail("corrupt", "a chunk not its hash");
      if (!this.discard) up.data.set(buf, i * chunk);
      up.held = i * chunk + want;
      this.chunksTaken++;
      if (this.#cutAt(++sent)) return;
    }
    if ((await c.recv()) !== null) throw new Error("past the blob");
    this.uploads.delete(key);
    const name = `kept/${size}-${hex(req.digest.subarray(0, 4))}`;
    this.blobs.set(name, up.data);
    await c.send({ case: "blobWritten", value: { name } });
    await c.stream.closeWrite();
  }

  async #subscribe(
    c: Conv,
    collection: string,
    cursor: { epoch: Uint8Array; seq: bigint } | undefined,
  ): Promise<void> {
    if (this.subscribeHook)
      return this.subscribeHook((value) => c.send({ case: "rows", value } as Body));
    let seq = 0n;
    let reset = true;
    if (cursor && hex(cursor.epoch) === hex(this.epoch) && cursor.seq <= this.seq) {
      seq = cursor.seq;
      reset = false;
    }
    for (;;) {
      const epoch = this.epoch;
      const head = this.seq;
      const rows = [...(this.rows.get(collection) ?? new Map<string, HeldRow>())]
        .filter(([, r]) => r.version > seq && (!reset || !r.deleted))
        .sort((a, b) => Number(a[1].version - b[1].version))
        .map(([id, r]) => ({ id, version: r.version, data: r.data, deleted: r.deleted }));
      const wake = this.#wait();
      await c.send({
        case: "rows",
        value: { reset, rows, cursor: { epoch, seq: head }, synced: true },
      } as Body);
      seq = head;
      reset = false;
      await wake;
      if (hex(this.epoch) !== hex(epoch)) {
        seq = 0n;
        reset = true;
      }
    }
  }

  async #log(c: Conv, log: string, epoch: Uint8Array, offset: bigint, tail: bigint): Promise<void> {
    let l = this.logs.get(log);
    if (!l) {
      l = { epoch: random16(), start: 0, entries: [] };
      this.logs.set(log, l);
    }
    let at = Number(offset);
    let reset = false;
    if (
      epoch.length === 0 ||
      hex(epoch) !== hex(l.epoch) ||
      at < l.start ||
      at > l.entries.length ||
      (tail > 0n && l.entries.length - at > Number(tail))
    ) {
      reset = true;
      at = tail > 0n ? Math.max(l.start, l.entries.length - Number(tail)) : l.start;
    }
    for (let first = true; ; first = false) {
      const wake = this.#wait();
      const entries = l.entries.slice(at);
      if (first || entries.length > 0)
        await c.send({
          case: "log",
          value: { reset, epoch: l.epoch, offset: BigInt(at), entries, synced: true },
        });
      at += entries.length;
      reset = false;
      await wake;
    }
  }
}

export type { Envelope };
