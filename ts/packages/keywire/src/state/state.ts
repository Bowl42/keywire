// State: a TypeScript device's shared collections, kept in step over its
// Client's connections, and its Remotes to the Nodes whose owned
// collections it follows (spec/state.md, sections 2 and 3.2).
import { create, type MessageInitShape, toBinary } from "@bufbuild/protobuf";
import { FIRST_EXTENSION_SERVICE, LAST_EXTENSION_SERVICE } from "../conn.ts";
import type { Attachment, Extension, ExtensionLink, RoleFeed, RoleState } from "../extension.ts";
import {
  type SharedEntry,
  SharedEntrySchema,
  SyncBatchSchema,
  type SyncSummary,
  type SyncSummarySchema,
} from "../gen/keywire/state/v1/state_pb.ts";
import type { GuestConn } from "../guest-conn.ts";
import type { Stream } from "../mux/stream.ts";
import type { Closed } from "../strict-proto.ts";
import {
  Forbidden,
  Indeterminate,
  InvalidExchange,
  NotReady,
  StateFull,
  Stopped,
} from "./errors.ts";
import {
  bounded,
  frameBoundOf,
  type SharedLimits,
  type StateLimits,
  sharedLimits,
  stateLimits,
  varintLen,
} from "./limits.ts";
import { type GuestOptions, Remote, type RemoteHost } from "./remote.ts";
import {
  BATCH_ENTRIES,
  BATCH_FILL,
  BUCKETS,
  compareBytes,
  compareNames,
  type Entry,
  Index,
  type Staged,
  utf8Len,
  validEntry,
  validName,
} from "./shared.ts";
import { memoryStore, type Stamp, type Store, type StoreChange } from "./store.ts";
import {
  CODE_INVALID,
  CODE_NOT_READY,
  CODE_REFUSED,
  Conv,
  closedForm,
  VERSION,
  VersionError,
} from "./wire.ts";

export const DEFAULT_SERVICE = 16;

const MIB = 1 << 20;
const GIB = 1 << 30;

// StateOptions tune State.open. An absent option takes its default; 0 is a
// value, checked against its bound (spec/state.md, section 7).
export interface StateOptions {
  // service is the extension service, 16 to 255; every device of the
  // Network uses the same.
  service?: number;
  limits?: Partial<StateLimits>;
  // collections are the shared collections this device replicates; owned
  // names are not declared on a client.
  collections: CollectionSpec[];
  // store keeps the shared collections; memoryStore() if absent.
  store?: Store;
  // nowMs is the clock shared writes are stamped with, Date.now by default.
  nowMs?: () => number;
  debounceMs?: number;
  intervalMs?: number;
  syncTimeoutMs?: number;
  requestTimeoutMs?: number;
  maxPendingCommands?: number;
  maxPendingBytes?: number;
  maxRemotes?: number;
  maxMirrors?: number;
  maxLogs?: number;
  // maxFeeds bounds the feed subscriptions of one Remote, as maxLogs its
  // log subscriptions: 64 by default, 1 to 1024.
  maxFeeds?: number;
  mirrorRows?: number;
  mirrorBytes?: number;
  maxQuerying?: number;
  maxWaitingQueries?: number;
  maxReading?: number;
  maxWaitingReads?: number;
  maxWriting?: number;
  maxWaitingWrites?: number;
  maxWaitingUpdates?: number;
  connectWaitMs?: number;
}

// CollectionSpec declares one shared collection.
export interface CollectionSpec {
  name: string;
  // participants are who replicate it: only owners, by default, or every
  // admitted device.
  participants?: "owners" | "admitted";
  limits?: Partial<SharedLimits>;
  // allow decides whether writer may write id: asked of this device's own
  // writes and of a member's entries. All by default.
  allow?: (writer: Uint8Array, id: string) => boolean;
  // compress has this device compress the collection's sync batches it
  // sends, where the connection can (spec/state.md, 5.5). Off by default.
  // Never set it on a collection holding secrets (credentials, tokens,
  // keys) beside rows a peer can influence: the lengths of compressed
  // records then tell that peer about the secret.
  compress?: boolean;
}

// Row is a row as a State or a Mirror holds it: version is this holder's
// sequence number of its last change.
export interface Row {
  id: string;
  version: bigint;
  data: Uint8Array;
  deleted: boolean;
  stamp?: Stamp;
}

export interface RowChanges {
  upserted: Row[];
  removed: string[];
}

export type Unsubscribe = () => void;

// Tx is what update's function gets: the replica as it stands with the
// function's own writes.
export interface Tx {
  get(collection: string, id: string): Uint8Array | undefined;
  put(collection: string, id: string, data: Uint8Array): void;
  delete(collection: string, id: string): void;
}

// Settings are StateOptions with every default taken.
export interface Settings {
  service: number;
  limits: StateLimits;
  frameBound: number;
  closed: Closed;
  nowMs: () => number;
  debounceMs: number;
  intervalMs: number;
  syncTimeoutMs: number;
  requestTimeoutMs: number;
  maxPendingCommands: number;
  maxPendingBytes: number;
  maxRemotes: number;
  maxMirrors: number;
  maxLogs: number;
  maxFeeds: number;
  mirrorRows: number;
  mirrorBytes: number;
  maxQuerying: number;
  maxWaitingQueries: number;
  maxReading: number;
  maxWaitingReads: number;
  maxWriting: number;
  maxWaitingWrites: number;
  maxWaitingUpdates: number;
  connectWaitMs: number;
}

interface Decl {
  name: string;
  participants: "owners" | "admitted";
  limits: SharedLimits;
  allow: ((writer: Uint8Array, id: string) => boolean) | undefined;
  compress: boolean;
}

interface Coll {
  decl: Decl;
  index: Index | undefined;
  open: boolean;
  // err is why a closed collection cannot be read or written.
  err: Error;
  // gen is the feed generation its replica was last validated at.
  gen: number;
  synced: boolean;
  // held is set while the store may hold rows of it.
  held: boolean;
  watchers: Set<(c: RowChanges) => void>;
}

interface LinkSync {
  active: Set<Stream>;
  outgoing: Promise<void> | undefined;
  requested: boolean;
  closed: boolean;
  interval: ReturnType<typeof setInterval> | undefined;
}

const rowOf = (e: Entry, version: bigint): Row => ({
  id: e.id,
  version,
  data: new Uint8Array(e.value),
  deleted: e.deleted,
  stamp: { timeMs: e.timeMs, counter: e.counter, writer: new Uint8Array(e.writer) },
});

// allowed reports whether role rs lets this device hold d's replica as
// validated at generation g: an owner (admitted) since no later than g.
function allowed(d: Decl, rs: RoleState, g: number): boolean {
  if (d.participants === "owners")
    return rs.role === "owner" && rs.ownerSince !== 0 && rs.ownerSince <= g;
  return rs.role !== "none" && rs.admittedSince !== 0 && rs.admittedSince <= g;
}

function settings(opts: StateOptions): Settings {
  const limits = stateLimits(opts.limits);
  const service = opts.service ?? DEFAULT_SERVICE;
  if (
    !Number.isInteger(service) ||
    service < FIRST_EXTENSION_SERVICE ||
    service > LAST_EXTENSION_SERVICE
  )
    throw new RangeError(
      `keywire: state service must be ${FIRST_EXTENSION_SERVICE} to ${LAST_EXTENSION_SERVICE}`,
    );
  const b = (v: number | undefined, d: number, lo: number, hi: number, name: string) =>
    bounded(v, d, lo, hi, name);
  const maxWriting = b(opts.maxWriting, 2, 1, 1024, "maxWriting");
  return {
    service,
    limits,
    frameBound: 0,
    closed: closedForm(limits),
    nowMs: opts.nowMs ?? Date.now,
    debounceMs: b(opts.debounceMs, 500, 1, 3_600_000, "debounceMs"),
    intervalMs: b(opts.intervalMs, 600_000, 1000, 7 * 86_400_000, "intervalMs"),
    syncTimeoutMs: b(opts.syncTimeoutMs, 10_000, 1000, 600_000, "syncTimeoutMs"),
    requestTimeoutMs: b(opts.requestTimeoutMs, 10_000, 1000, 300_000, "requestTimeoutMs"),
    maxPendingCommands: b(opts.maxPendingCommands, 256, 1, 65536, "maxPendingCommands"),
    maxPendingBytes: b(opts.maxPendingBytes, 16 * MIB, 1024, GIB, "maxPendingBytes"),
    maxRemotes: b(opts.maxRemotes, 64, 1, 1024, "maxRemotes"),
    maxMirrors: b(opts.maxMirrors, 64, 1, 1024, "maxMirrors"),
    maxLogs: b(opts.maxLogs, 64, 1, 1024, "maxLogs"),
    maxFeeds: b(opts.maxFeeds, 64, 1, 1024, "maxFeeds"),
    mirrorRows: b(opts.mirrorRows, 65536, 1, 1 << 24, "mirrorRows"),
    mirrorBytes: b(opts.mirrorBytes, 64 * MIB, 1024, GIB, "mirrorBytes"),
    maxQuerying: b(opts.maxQuerying, 4, 1, 1024, "maxQuerying"),
    maxWaitingQueries: b(opts.maxWaitingQueries, 256, 0, 65536, "maxWaitingQueries"),
    maxReading: b(opts.maxReading, 2, 1, 1024, "maxReading"),
    maxWaitingReads: b(opts.maxWaitingReads, 256, 0, 65536, "maxWaitingReads"),
    maxWriting,
    maxWaitingWrites: b(opts.maxWaitingWrites, 256, 0, 65536, "maxWaitingWrites"),
    maxWaitingUpdates: b(opts.maxWaitingUpdates, 256, 0, 65536, "maxWaitingUpdates"),
    connectWaitMs: b(opts.connectWaitMs, 30_000, 0, 600_000, "connectWaitMs"),
  };
}

function declare(specs: unknown, l: StateLimits): Decl[] {
  if (!Array.isArray(specs)) throw new TypeError("keywire: state collections is an array");
  if (specs.length > l.maxCollections)
    throw new RangeError(`keywire: at most ${l.maxCollections} shared collections`);
  const out: Decl[] = [];
  const names = new Set<string>();
  for (const c of specs as CollectionSpec[]) {
    if (!validName(c?.name, l.maxName))
      throw new RangeError(
        `keywire: a collection name is 1 to ${l.maxName} bytes of UTF-8 with no control character`,
      );
    if (names.has(c.name)) throw new RangeError(`keywire: collection ${c.name} declared twice`);
    names.add(c.name);
    const participants = c.participants ?? "owners";
    if (participants !== "owners" && participants !== "admitted")
      throw new RangeError("keywire: participants are owners or admitted");
    if (c.allow !== undefined && typeof c.allow !== "function")
      throw new TypeError("keywire: allow is a function");
    out.push({
      name: c.name,
      participants,
      limits: sharedLimits(c.limits, l),
      allow: c.allow,
      compress: c.compress === true,
    });
  }
  return out.sort((a, b) => compareNames(a.name, b.name));
}

// frameBound is the largest message a State under limits with collections
// sends or takes (spec/state.md, 5.4).
export function frameBound(limits: StateLimits, collections: CollectionSpec[]): number {
  return frameBoundOf(
    limits,
    declare(collections, limits).map((d) => d.limits),
  );
}

// State is this device's shared collections and Remotes. Pass extension()
// to the Client, as one of its extensions, then await ready().
export class State implements RemoteHost {
  readonly settings: Settings;
  readonly #store: Store;
  readonly #names: string[];
  readonly #colls = new Map<string, Coll>();
  // #seq numbers the changes this State has held since it opened.
  #seq = 0n;
  #queue: Promise<unknown> = Promise.resolve();
  #waitingUpdates = 0;
  #roleChain: Promise<void> = Promise.resolve();
  #extension: Extension | undefined;
  #attached = false;
  #self: Uint8Array | undefined;
  #feed: RoleFeed | undefined;
  #unfeed: (() => void) | undefined;
  #ready = false;
  readonly #readyP: PromiseWithResolvers<void> = Promise.withResolvers();
  #stopped: Error | undefined;
  #closing: Promise<void> | undefined;
  readonly #links = new Map<ExtensionLink, LinkSync>();
  #push: ReturnType<typeof setTimeout> | undefined;
  readonly #nodes = new Map<string, Remote>();
  readonly #remotes = new Set<Remote>();
  // #syncCompress is set when a collection is declared compressed.
  readonly #syncCompress: boolean;

  private constructor(s: Settings, store: Store, decls: Decl[]) {
    this.settings = s;
    this.#store = store;
    this.#names = decls.map((d) => d.name);
    this.#syncCompress = decls.some((d) => d.compress);
    for (const d of decls)
      this.#colls.set(d.name, {
        decl: d,
        index: undefined,
        open: false,
        err: new NotReady(),
        gen: 0,
        synced: false,
        held: true,
        watchers: new Set(),
      });
    // ready() rejects only for those who wait on it.
    this.#readyP.promise.catch(() => {});
  }

  // open checks opts and makes the State; shared collections stay closed
  // until its extension is attached and their first open completes.
  static async open(opts: StateOptions): Promise<State> {
    if (typeof opts !== "object" || opts === null)
      throw new TypeError("keywire: State.open takes options");
    const s = settings(opts);
    const decls = declare(opts.collections, s.limits);
    s.frameBound = frameBoundOf(
      s.limits,
      decls.map((d) => d.limits),
    );
    if (opts.nowMs !== undefined && typeof opts.nowMs !== "function")
      throw new TypeError("keywire: nowMs is a function");
    return new State(s, opts.store ?? memoryStore(), decls);
  }

  // extension is what the Client runs this State's service through: pass
  // it as one of the Client's extensions, one Client only.
  extension(): Extension {
    this.#extension ??= {
      service: this.settings.service,
      attach: (a) => this.#attach(a),
      serve: (link, stream) => void this.#serve(link, stream),
      connected: (link) => this.#connected(link),
      ended: (link) => this.#ended(link),
    };
    return this.#extension;
  }

  // ready resolves once the first open of the shared collections completes,
  // or rejects with Stopped if the State stops or closes first.
  ready(): Promise<void> {
    return this.#readyP.promise;
  }

  // update runs fn on the replica: its writes are staged, kept with one
  // store write, then applied and told to watchers. fn is synchronous. If
  // the write fails, nothing is applied.
  update(fn: (tx: Tx) => void): Promise<void> {
    if (this.#stopped) return Promise.reject(new Stopped(this.#stopped));
    // One runs and at most maxWaitingUpdates wait behind it.
    if (this.#waitingUpdates > this.settings.maxWaitingUpdates)
      return Promise.reject(new StateFull("too many updates are waiting"));
    this.#waitingUpdates++;
    return this.#serial(async () => {
      this.#check();
      const tx = new StateTx(this, this.#self);
      let r: unknown;
      try {
        r = fn(tx);
      } finally {
        // A tx kept past fn changes nothing: what is written is fixed here.
        tx.end();
      }
      if (r instanceof Promise || (typeof r === "object" && r !== null && "then" in r))
        throw new TypeError("keywire: an update's function is synchronous");
      const changes = tx.changes();
      if (changes.length === 0) return;
      for (const [name, st] of tx.staged) {
        const c = this.#colls.get(name)!;
        if (!c.open || c.index !== st.index) throw c.err;
      }
      await this.#write(changes);
      this.#publish(tx.staged);
    }).finally(() => {
      this.#waitingUpdates--;
    });
  }

  // get is id's row of collection, unless it has none or it is deleted.
  get(collection: string, id: string): Row | undefined {
    const c = this.#openColl(collection);
    const e = c.index!.get(id);
    if (!e || e.deleted) return undefined;
    return rowOf(e, c.index!.version(id)!);
  }

  // rows are collection's rows, in order of their ids' bytes.
  rows(collection: string): IterableIterator<Row> {
    const x = this.#openColl(collection).index!;
    return x
      .entries()
      .filter((e) => !e.deleted)
      .map((e) => rowOf(e, x.version(e.id)!))
      [Symbol.iterator]();
  }

  // watch calls onChange after every change of collection, local or
  // synced, and when it is told synced; what onChange throws is ignored.
  watch(collection: string, onChange: (c: RowChanges) => void): Unsubscribe {
    const c = this.#coll(collection);
    c.watchers.add(onChange);
    return () => c.watchers.delete(onChange);
  }

  // synced reports whether collection has completed an exchange with an
  // owner since it opened, or this device is one.
  synced(collection: string): boolean {
    const c = this.#coll(collection);
    return c.open && c.synced;
  }

  // node is the open Remote for the Node whose static key is key, made if
  // there is none.
  node(key: Uint8Array): Remote {
    this.#check();
    if (!(key instanceof Uint8Array) || key.length !== 32)
      throw new RangeError("keywire: a Node's key is 32 bytes");
    const k = hexKey(key);
    const have = this.#nodes.get(k);
    if (have) return have;
    const r = this.#newRemote(new Uint8Array(key), undefined, undefined);
    this.#nodes.set(k, r);
    for (const link of this.#links.keys()) if (compareBytes(link.peer, key) === 0) r.linked(link);
    return r;
  }

  // guest is a new Remote on the links connect makes, as a guest of a Node:
  // it dials and backs off itself, and closes itself once the share ended.
  guest(connect: () => Promise<GuestConn>, opts: GuestOptions = {}): Remote {
    this.#check();
    if (typeof connect !== "function") throw new TypeError("keywire: connect is a function");
    return this.#newRemote(undefined, connect, opts);
  }

  // close waits for updates in flight, closes every Remote, then the store.
  close(): Promise<void> {
    this.#closing ??= (async () => {
      this.#stop(new Stopped("the state closed"));
      await this.#queue.catch(() => {});
      await this.#store.close();
    })();
    return this.#closing;
  }

  #newRemote(
    key: Uint8Array | undefined,
    connect: (() => Promise<GuestConn>) | undefined,
    opts: GuestOptions | undefined,
  ): Remote {
    if (this.#remotes.size >= this.settings.maxRemotes)
      throw new StateFull(`at most ${this.settings.maxRemotes} Remotes are open`);
    const r = new Remote(this, key, connect, opts);
    this.#remotes.add(r);
    return r;
  }

  // removed frees a closed Remote's slot.
  removed(r: Remote): void {
    this.#remotes.delete(r);
    if (r.key) {
      const k = hexKey(r.key);
      if (this.#nodes.get(k) === r) this.#nodes.delete(k);
    }
  }

  get stopped(): Error | undefined {
    return this.#stopped;
  }

  #check(): void {
    if (this.#stopped) throw new Stopped(this.#stopped);
  }

  #coll(collection: string): Coll {
    const c = this.#colls.get(collection);
    if (!c) throw new RangeError(`keywire: no shared collection ${collection} is declared`);
    return c;
  }

  #openColl(collection: string): Coll {
    const c = this.#coll(collection);
    this.#check();
    if (!c.open) throw c.err;
    return c;
  }

  // stagedOf is a stage over collection's replica, for a Tx.
  stagedOf(collection: string): { staged: Staged; decl: Decl; nowMs: number } {
    const c = this.#openColl(collection);
    return { staged: c.index!.stage(), decl: c.decl, nowMs: this.settings.nowMs() };
  }

  // #serial runs fn after every update, merge and discard before it.
  #serial<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.#queue.then(fn);
    this.#queue = run.catch(() => {});
    return run;
  }

  async #write(changes: StoreChange[]): Promise<void> {
    try {
      await this.#store.write(changes);
    } catch (e) {
      if (e instanceof Indeterminate) this.#stop(e);
      throw e;
    }
  }

  // #publish applies committed stages to their collections, unless one was
  // closed meanwhile, and tells watchers.
  #publish(staged: Map<string, Staged>): void {
    let shared = false;
    for (const [name, st] of staged) {
      const c = this.#colls.get(name)!;
      if (!c.open || c.index !== st.index) continue;
      const changes: RowChanges = { upserted: [], removed: [] };
      for (const e of st.changed()) {
        const was = st.index.get(e.id);
        if (e.deleted) {
          if (was && !was.deleted) changes.removed.push(e.id);
        } else changes.upserted.push(rowOf(e, 0n));
      }
      st.commit(() => ++this.#seq);
      for (const r of changes.upserted) r.version = st.index.version(r.id)!;
      this.#tell(c, changes);
      shared = true;
    }
    if (shared) this.#schedulePush();
  }

  #tell(c: Coll, changes: RowChanges): void {
    for (const w of [...c.watchers]) {
      try {
        w(changes);
      } catch {
        // A watcher's throw is its own.
      }
    }
  }

  // #close closes c at once: reads and writes fail with err, and its
  // watchers learn its rows are gone.
  #close(c: Coll, err: Error): void {
    const removed = c.open
      ? c
          .index!.entries()
          .filter((e) => !e.deleted)
          .map((e) => e.id)
      : [];
    c.open = false;
    c.err = err;
    c.index = undefined;
    c.synced = false;
    if (removed.length > 0) this.#tell(c, { upserted: [], removed });
  }

  #stop(err: Error): void {
    if (this.#stopped) return;
    this.#stopped = err;
    this.#unfeed?.();
    const stopped = err instanceof Stopped ? err : new Stopped(err);
    for (const c of this.#colls.values()) this.#close(c, stopped);
    clearTimeout(this.#push);
    for (const [link, s] of this.#links) {
      this.#links.delete(link);
      s.closed = true;
      clearInterval(s.interval);
      for (const st of s.active) st.reset(CODE_REFUSED);
    }
    for (const r of [...this.#remotes]) r.close();
    this.#readyP.reject(stopped);
  }

  #attach(a: Attachment): void {
    if (this.#attached) throw new Error("keywire: a State attaches to one Client, once");
    this.#check();
    if (!a?.role) throw new Error("keywire: a State needs a role feed");
    this.#attached = true;
    this.#self = new Uint8Array(a.self);
    this.#feed = a.role;
    this.#unfeed = a.role.onChange(() => this.#roleChanged());
    this.#roleChain = this.#roleChain
      .then(() => this.#openShared())
      .then(() => {
        this.#ready = true;
        this.#readyP.resolve();
        // Exchanges refused before now are opened again.
        for (const [link, s] of this.#links) void this.#sync(link, s);
      })
      .catch((e) => this.#stop(e instanceof Error ? e : new Error(String(e))));
  }

  // #roleChanged closes at once every open collection the role no longer
  // allows, then discards it and opens those it now allows; a failed
  // discard stops the State (spec/state.md, 2.6).
  #roleChanged(): void {
    const feed = this.#feed!;
    const rs = feed.state();
    if (rs.closed) {
      this.#stop(new Stopped("the role feed ended"));
      return;
    }
    if (this.#stopped) return;
    const lost: Coll[] = [];
    for (const c of this.#colls.values()) {
      if (!c.open) continue;
      if (allowed(c.decl, rs, c.gen)) {
        c.gen = rs.generation;
        continue;
      }
      this.#close(c, new Forbidden(`this device may not hold ${c.decl.name}`));
      lost.push(c);
    }
    if (lost.length > 0)
      for (const s of this.#links.values()) for (const st of s.active) st.reset(CODE_REFUSED);
    this.#roleChain = this.#roleChain
      .then(async () => {
        if (lost.length > 0) {
          await this.#serial(() =>
            this.#write(lost.map((c) => ({ collection: c.decl.name, discard: true as const }))),
          );
          for (const c of lost) c.held = false;
        }
        await this.#openShared();
        for (const [link, s] of this.#links) void this.#sync(link, s);
      })
      .catch((e) => this.#stop(e instanceof Error ? e : new Error(String(e))));
  }

  // #openShared opens every closed collection the role allows, having
  // discarded every one it forbids: it notes the feed's generation, loads
  // while they stay closed, and opens them only if the generation is still
  // that one, else starts again.
  async #openShared(): Promise<void> {
    const feed = this.#feed!;
    // outdated are collections whose load a role loss outdated: what the
    // store holds of them is discarded, even if the role allows them again.
    const outdated = new Set<Coll>();
    for (;;) {
      const rs = feed.state();
      if (rs.closed) throw new Stopped("the role feed ended");
      this.#check();
      const g = rs.generation;
      const discard: Coll[] = [];
      const load: Coll[] = [];
      for (const c of this.#colls.values()) {
        if (c.open) continue;
        if (allowed(c.decl, rs, g)) load.push(c);
        else discard.push(c);
      }
      const held = [...new Set([...discard, ...outdated])].filter((c) => c.held);
      outdated.clear();
      if (held.length > 0) {
        await this.#serial(() =>
          this.#write(held.map((c) => ({ collection: c.decl.name, discard: true as const }))),
        );
        for (const c of held) c.held = false;
      }
      for (const c of discard) c.err = new Forbidden(`this device may not hold ${c.decl.name}`);
      const loaded = new Map<Coll, Index>();
      for (const c of load) loaded.set(c, await this.#load(c.decl));
      const again = await this.#serial(async () => {
        this.#check();
        const now = feed.state();
        if (now.closed) throw new Stopped("the role feed ended");
        if (now.generation !== g) {
          for (const c of loaded.keys()) if (!allowed(c.decl, now, g)) outdated.add(c);
          return true;
        }
        for (const [c, x] of loaded) {
          c.index = x;
          c.open = true;
          c.held = true;
          c.gen = g;
          c.synced = rs.role === "owner";
          const upserted = x
            .entries()
            .filter((e) => !e.deleted)
            .map((e) => rowOf(e, x.version(e.id)!));
          this.#tell(c, { upserted, removed: [] });
        }
        return false;
      });
      if (!again) return;
    }
  }

  // #load reads d's rows from the store into an index, refusing them past
  // the collection's limits before holding more.
  async #load(d: Decl): Promise<Index> {
    const l = d.limits;
    const rows = await this.#store.load(d.name, l.maxEntries, l.maxBytes);
    const x = new Index(d.name);
    let bytes = 0;
    for (const r of rows) {
      const e: Entry = {
        id: r.id,
        value: r.data,
        deleted: r.deleted,
        timeMs: r.stamp.timeMs,
        counter: r.stamp.counter,
        writer: r.stamp.writer,
      };
      if (!validEntry(e, l) || x.get(e.id))
        throw new Error(`keywire: the store holds a row of ${d.name} its limits refuse`);
      bytes += utf8Len(e.id) + e.value.length;
      if (x.length + 1 > l.maxEntries || bytes > l.maxBytes)
        throw new StateFull(`the store holds more of ${d.name} than its limits allow`);
      x.set(e, ++this.#seq);
    }
    return x;
  }

  // Sync.

  #connected(link: ExtensionLink): void {
    if (this.#stopped) return;
    const s: LinkSync = {
      active: new Set(),
      outgoing: undefined,
      requested: false,
      closed: false,
      interval: undefined,
    };
    this.#links.set(link, s);
    s.interval = setInterval(() => {
      const roles = link.roles();
      if (roles?.local === "owner" && roles.remote === "owner") void this.#sync(link, s);
    }, this.settings.intervalMs);
    if (this.#ready && link.dialer) void this.#sync(link, s);
    this.#nodes.get(hexKey(link.peer))?.linked(link);
  }

  #ended(link: ExtensionLink): void {
    const s = this.#links.get(link);
    this.#nodes.get(hexKey(link.peer))?.unlinked(link);
    if (!s) return;
    this.#links.delete(link);
    s.closed = true;
    clearInterval(s.interval);
    for (const st of s.active) st.reset(CODE_REFUSED);
    // What it carried, or was to, may be lost: the link that now carries
    // the device's new streams catches up, once the Client has chosen it.
    setTimeout(() => this.#syncPrimary(link.peer), 0);
  }

  // links are the current links to the device with key, latest last.
  links(key: Uint8Array): ExtensionLink[] {
    return [...this.#links.keys()].filter((l) => compareBytes(l.peer, key) === 0);
  }

  #schedulePush(): void {
    if (this.#stopped) return;
    clearTimeout(this.#push);
    this.#push = setTimeout(() => {
      for (const [link, s] of this.#links) void this.#sync(link, s);
    }, this.settings.debounceMs);
  }

  // #syncPrimary syncs on the link to the device with key that new
  // streams take, if any.
  #syncPrimary(key: Uint8Array): void {
    if (this.#stopped) return;
    for (const [l, ls] of this.#links)
      if (compareBytes(l.peer, key) === 0 && l.primary?.() !== false) {
        void this.#sync(l, ls);
        return;
      }
  }

  // #sync runs one more exchange this device opens on link, after any in
  // progress; asks that come meanwhile fold into one. Sync runs once per
  // device, on the link new streams to it take: none on an extra path,
  // as every ask goes to that one too.
  #sync(link: ExtensionLink, s: LinkSync): Promise<void> {
    if (s.closed || !this.#ready || link.primary?.() === false) return Promise.resolve();
    s.requested = true;
    s.outgoing ??= (async () => {
      while (s.requested && !s.closed) {
        s.requested = false;
        if (s.active.size >= this.settings.limits.syncsPerConn) continue;
        if (this.#syncable(link).length === 0) continue;
        let stream: Stream;
        try {
          // The exchange asks for compression if a collection is declared
          // compressed; only its batches are, the rest goes plain.
          stream = link.openStream({ compress: this.#syncCompress });
        } catch {
          continue;
        }
        stream.setWriteCompression(false);
        await this.#run(link, s, stream, undefined);
      }
    })().finally(() => {
      s.outgoing = undefined;
    });
    return s.outgoing;
  }

  async #run(
    link: ExtensionLink,
    s: LinkSync,
    stream: Stream,
    open: { conv: Conv; summary: SyncSummary } | undefined,
  ): Promise<void> {
    s.active.add(stream);
    const timeout = setTimeout(() => stream.reset(CODE_REFUSED), this.settings.syncTimeoutMs);
    try {
      const conv = open?.conv ?? new Conv(stream, this.settings.frameBound, this.settings.closed);
      await this.#exchange(conv, link, open?.summary);
    } catch {
      stream.reset(CODE_INVALID);
    } finally {
      clearTimeout(timeout);
      s.active.delete(stream);
    }
  }

  async #serve(link: ExtensionLink, stream: Stream): Promise<void> {
    if (this.#stopped) {
      stream.reset(CODE_REFUSED);
      return;
    }
    // Nothing is compressed unless a declaration asks for it, whatever
    // the opener asked.
    stream.setWriteCompression(false);
    const conv = new Conv(
      stream,
      this.settings.frameBound,
      this.settings.closed,
      this.settings.limits.maxName,
    );
    const timer = setTimeout(() => stream.reset(CODE_INVALID), this.settings.requestTimeoutMs);
    let env: Awaited<ReturnType<Conv["recv"]>>;
    try {
      env = await conv.recvRequest();
    } catch (e) {
      clearTimeout(timer);
      // A first message of another version is answered whatever its body:
      // its version comes first (spec/state.md, 5.1).
      const v = e instanceof VersionError ? e.env.version : conv.lastVersion;
      if (!conv.receivedTrace && v !== undefined && v !== 0 && v !== VERSION) {
        try {
          await conv.send({
            case: "failure",
            value: {
              code: "version",
              message: `this State speaks version ${VERSION}`,
              supported: [VERSION],
            },
          });
          await stream.closeWrite();
        } catch {
          stream.reset(CODE_INVALID);
        }
        return;
      }
      stream.reset(CODE_INVALID);
      return;
    }
    clearTimeout(timer);
    if (!env) {
      stream.reset(CODE_INVALID);
      return;
    }
    if (env.body.case === "syncOpen") {
      if (!this.#ready) {
        stream.reset(CODE_NOT_READY);
        return;
      }
      const s = this.#links.get(link);
      if (!s || s.closed || s.active.size >= this.settings.limits.syncsPerConn) {
        stream.reset(CODE_REFUSED);
        return;
      }
      await this.#run(link, s, stream, { conv, summary: env.body.value });
      return;
    }
    // A TypeScript State serves no owned collection.
    try {
      await conv.send({
        case: "failure",
        value: { code: "forbidden", message: "this device serves no owned requests" },
      });
      await stream.closeWrite();
    } catch {
      stream.reset(CODE_INVALID);
    }
  }

  // #syncable are the shared collections, ascending, open and syncing with
  // link's peer now.
  #syncable(link: ExtensionLink): string[] {
    const roles = link.roles();
    if (!roles || this.#stopped) return [];
    return this.#names.filter((n) => {
      const c = this.#colls.get(n)!;
      return c.open && mayShare(c.decl, roles.local, roles.remote);
    });
  }

  #stillShares(link: ExtensionLink, name: string): boolean {
    const roles = link.roles();
    const c = this.#colls.get(name)!;
    return !this.#stopped && !!roles && c.open && mayShare(c.decl, roles.local, roles.remote);
  }

  // #exchange runs one anti-entropy exchange on conv: as its opener if open
  // is undefined, else answering open (spec/state.md, 5.3).
  async #exchange(conv: Conv, link: ExtensionLink, open: SyncSummary | undefined): Promise<void> {
    let colls: string[];
    let remote: Map<string, Uint8Array[]>;
    if (!open) {
      const mine = this.#syncable(link);
      await this.#purgeLapsed(mine);
      await conv.send({ case: "syncOpen", value: this.#summary(mine) });
      const env = await conv.recv();
      if (env?.body.case !== "syncSummary") throw new InvalidExchange("no sync summary");
      [remote, colls] = this.#readSummary(env.body.value);
      const named = new Set(mine);
      if (colls.some((c) => !named.has(c))) throw new InvalidExchange("an unnamed collection");
    } else {
      const [theirs, names] = this.#readSummary(open);
      const mine = new Set(this.#syncable(link));
      colls = names.filter((n) => mine.has(n));
      remote = theirs;
      await this.#purgeLapsed(colls);
      await conv.send({ case: "syncSummary", value: this.#summary(colls) });
    }
    const fail = (e: unknown) => {
      conv.stream.reset(CODE_INVALID);
      throw e;
    };
    const sending = (async () => {
      await this.#sendEntries(conv, link, colls, remote);
      await conv.stream.closeWrite();
    })().catch(fail);
    const receiving = this.#receiveEntries(conv, link, colls).catch(fail);
    sending.catch(() => {});
    receiving.catch(() => {});
    await Promise.all([sending, receiving]);
    if (link.roles()?.remote === "owner") this.#markSynced(colls);
  }

  #readSummary(m: SyncSummary): [Map<string, Uint8Array[]>, string[]] {
    const out = new Map<string, Uint8Array[]>();
    const names: string[] = [];
    for (const cd of m.collections) {
      const name = cd.collection;
      if (
        !validName(name, this.settings.limits.maxName) ||
        (names.length > 0 && compareNames(names.at(-1)!, name) >= 0) ||
        cd.buckets.length !== BUCKETS ||
        cd.buckets.some((b) => b.length !== 32)
      )
        throw new InvalidExchange("a malformed sync summary");
      out.set(name, cd.buckets);
      names.push(name);
    }
    return [out, names];
  }

  #summary(collections: string[]): MessageInitShape<typeof SyncSummarySchema> {
    return {
      collections: collections.map((name) => {
        const c = this.#colls.get(name)!;
        const buckets = c.open
          ? c.index!.digests()
          : Array.from({ length: BUCKETS }, () => new Uint8Array(32));
        return { collection: name, buckets };
      }),
    };
  }

  // #sendEntries sends the entries of every bucket of collections whose
  // digest differs from remote's, collection by collection.
  async #sendEntries(
    conv: Conv,
    link: ExtensionLink,
    collections: string[],
    remote: Map<string, Uint8Array[]>,
  ): Promise<void> {
    for (const name of collections) {
      if (!this.#stillShares(link, name)) throw new InvalidExchange("no longer shared");
      const compress = this.#colls.get(name)!.decl.compress;
      let entries = this.#colls.get(name)!.index!.differing(remote.get(name)!);
      while (entries.length > 0) {
        const batch: SharedEntry[] = [];
        let size = 1 + varintLen(utf8Len(name)) + utf8Len(name);
        for (const e of entries.slice(0, BATCH_ENTRIES)) {
          const m = toWire(e);
          const n = toBinary(SharedEntrySchema, m).length;
          const field = 1 + varintLen(n) + n;
          if (batch.length > 0 && size + field > BATCH_FILL) break;
          batch.push(m);
          size += field;
        }
        if (!this.#stillShares(link, name)) throw new InvalidExchange("no longer shared");
        // A write's compression is fixed as it is called: this batch alone
        // is compressed as its collection declares.
        conv.stream.setWriteCompression(compress);
        const sent = conv.send({ case: "syncBatch", value: { collection: name, entries: batch } });
        conv.stream.setWriteCompression(false);
        await sent;
        entries = entries.slice(batch.length);
      }
    }
  }

  // #receiveEntries reads the peer's batches until it closes its side,
  // merging each as it comes.
  async #receiveEntries(conv: Conv, link: ExtensionLink, collections: string[]): Promise<void> {
    const ins = new Set(collections);
    let current = "";
    let last = "";
    let count = 0;
    let size = 0;
    const wire = { maxID: this.settings.limits.maxName, maxValue: this.settings.limits.maxValue };
    for (;;) {
      const env = await conv.recv();
      if (env === null) return;
      if (env.body.case !== "syncBatch" || env.body.value.entries.length === 0)
        throw new InvalidExchange("not a sync batch");
      const batch = env.body.value;
      const name = batch.collection;
      if (!ins.has(name) || compareNames(name, current) < 0)
        throw new InvalidExchange("a batch out of order");
      if (name !== current) {
        current = name;
        last = "";
        count = 0;
        size = 0;
      }
      if (
        batch.entries.length > 1 &&
        conv.lastSize > BATCH_FILL &&
        toBinary(SyncBatchSchema, create(SyncBatchSchema, batch)).length > BATCH_FILL
      )
        throw new InvalidExchange("a batch past 64 KiB");
      const d = this.#colls.get(name)!.decl;
      const entries: Entry[] = [];
      for (const w of batch.entries) {
        if (w.timeMs > BigInt(Number.MAX_SAFE_INTEGER))
          throw new InvalidExchange("a time past 2^53-1");
        const e: Entry = {
          id: w.id,
          value: w.value,
          deleted: w.deleted,
          timeMs: Number(w.timeMs),
          counter: w.counter,
          writer: w.writer,
        };
        // An entry of a shape no device takes breaks the protocol; one past
        // only this device's limits is left at merging.
        if (!validEntry(e, wire) || (last !== "" && compareNames(e.id, last) <= 0))
          throw new InvalidExchange("an invalid entry");
        last = e.id;
        count++;
        size += utf8Len(e.id) + e.value.length;
        if (count > d.limits.maxEntries || size > d.limits.maxBytes)
          throw new InvalidExchange("entries past the collection's limits");
        entries.push(e);
      }
      await this.#merge(link, d, entries);
    }
  }

  // #merge takes entries link's peer sent into collection d, in one store
  // write. Both ends' roles are checked once its turn comes, so a batch
  // that waited behind other writes is judged by the roles current then.
  #merge(link: ExtensionLink, d: Decl, entries: Entry[]): Promise<void> {
    if (entries.length === 0) return Promise.resolve();
    return this.#serial(async () => {
      this.#check();
      const c = this.#colls.get(d.name)!;
      if (!c.open) throw c.err;
      if (!this.#stillShares(link, d.name)) throw new InvalidExchange("no longer shared");
      if (link.roles()?.remote !== "owner") {
        // A member gives only its own writes, as allow permits.
        const peer = link.peer;
        entries = entries.filter(
          (e) => compareBytes(e.writer, peer) === 0 && (!d.allow || d.allow(peer, e.id)),
        );
        if (entries.length === 0) return;
      }
      const st = c.index!.stage();
      const now = this.settings.nowMs();
      for (const e of entries) st.merge(e, now, d.limits, true);
      const changed = st.changed();
      if (changed.length === 0) return;
      await this.#write(changed.map((e) => ({ collection: d.name, put: storedOf(e) })));
      this.#publish(new Map([[d.name, st]]));
    });
  }

  // #purgeLapsed purges the deletions of collections older than retention.
  #purgeLapsed(collections: string[]): Promise<void> {
    return this.#serial(async () => {
      const now = this.settings.nowMs();
      const lapsed: [Coll, string[]][] = [];
      for (const name of collections) {
        const c = this.#colls.get(name)!;
        if (!c.open) continue;
        const ids = c.index!.lapsed(now, c.decl.limits);
        if (ids.length > 0) lapsed.push([c, ids]);
      }
      if (lapsed.length === 0) return;
      const index = new Map(lapsed.map(([c]) => [c, c.index]));
      await this.#write(
        lapsed.flatMap(([c, ids]) => ids.map((id) => ({ collection: c.decl.name, purge: id }))),
      );
      for (const [c, ids] of lapsed)
        if (c.open && c.index === index.get(c)) for (const id of ids) c.index!.remove(id);
    });
  }

  #markSynced(collections: string[]): void {
    for (const name of collections) {
      const c = this.#colls.get(name)!;
      if (c.open && !c.synced) {
        c.synced = true;
        this.#tell(c, { upserted: [], removed: [] });
      }
    }
  }
}

function mayShare(d: Decl, local: string, remote: string): boolean {
  if (d.participants === "owners") return local === "owner" && remote === "owner";
  return true;
}

export const hexKey = (k: Uint8Array) =>
  Array.from(k, (b) => b.toString(16).padStart(2, "0")).join("");

function toWire(e: Entry): SharedEntry {
  return create(SharedEntrySchema, {
    id: e.id,
    value: e.value,
    deleted: e.deleted,
    timeMs: BigInt(e.timeMs),
    counter: e.counter,
    writer: e.writer,
  });
}

const storedOf = (e: Entry) => ({
  id: e.id,
  data: e.value,
  deleted: e.deleted,
  stamp: { timeMs: e.timeMs, counter: e.counter, writer: e.writer },
});

// StateTx stages an update's writes.
class StateTx implements Tx {
  readonly staged = new Map<string, Staged>();
  readonly #decls = new Map<string, Decl>();
  #rows = 0;
  #bytes = 0;
  #now = 0;
  #ended = false;

  constructor(
    readonly state: State,
    readonly self: Uint8Array | undefined,
  ) {}

  end(): void {
    this.#ended = true;
  }

  #stage(collection: string): [Staged, Decl] {
    if (this.#ended) throw new Error("keywire: a Tx is used only inside its update");
    let st = this.staged.get(collection);
    if (!st) {
      const s = this.state.stagedOf(collection);
      st = s.staged;
      this.#now = s.nowMs;
      this.staged.set(collection, st);
      this.#decls.set(collection, s.decl);
    }
    return [st, this.#decls.get(collection)!];
  }

  get(collection: string, id: string): Uint8Array | undefined {
    const [st] = this.#stage(collection);
    const e = st.get(id);
    return e && !e.deleted ? new Uint8Array(e.value) : undefined;
  }

  put(collection: string, id: string, data: Uint8Array): void {
    if (!(data instanceof Uint8Array)) throw new TypeError("keywire: a row's data is a Uint8Array");
    this.#write(collection, id, data, false);
  }

  delete(collection: string, id: string): void {
    this.#write(collection, id, new Uint8Array(0), true);
  }

  #write(collection: string, id: string, data: Uint8Array, deleted: boolean): void {
    const [st, d] = this.#stage(collection);
    const l = d.limits;
    if (!validName(id, l.maxID) || data.length > l.maxValue)
      throw new RangeError(
        `keywire: an id of ${collection} is 1 to ${l.maxID} bytes of UTF-8 with no control character, and a value at most ${l.maxValue} bytes`,
      );
    const self = this.self;
    if (!self) throw new NotReady();
    if (d.allow && !d.allow(new Uint8Array(self), id))
      throw new Forbidden(`allow refuses this device ${id} of ${collection}`);
    const cur = st.get(id);
    if (deleted && (!cur || cur.deleted)) return;
    const rows = this.#rows + 1;
    const bytes = this.#bytes + utf8Len(id) + data.length;
    if (rows > this.state.settings.limits.txRows || bytes > this.state.settings.limits.txBytes)
      throw new StateFull("an update's writes are past txRows or txBytes");
    const { timeMs, counter } = st.next(this.#now);
    const out = st.merge(
      { id, value: data, deleted, timeMs, counter, writer: self },
      this.#now,
      l,
      false,
    );
    if (out === "full")
      throw new StateFull(
        `${collection} holds at most ${l.maxEntries} rows and ${l.maxBytes} bytes`,
      );
    if (out !== "applied") throw new Error(`keywire: the write to ${collection} was not taken`);
    this.#rows = rows;
    this.#bytes = bytes;
  }

  changes(): StoreChange[] {
    const out: StoreChange[] = [];
    for (const [name, st] of this.staged)
      for (const e of st.changed()) out.push({ collection: name, put: storedOf(e) });
    return out;
  }
}
