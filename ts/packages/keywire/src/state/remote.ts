// Remote: this device's view of one Node's owned collections, logs,
// commands, queries, blobs and channels, over whatever link it has to that
// Node (spec/state.md, 2.4, 2.5, 2.7 and 3.2).
import type { MessageInitShape } from "@bufbuild/protobuf";
import type { StreamOptions } from "../conn.ts";
import { KeywireError } from "../errors.ts";
import type { ExtensionLink } from "../extension.ts";
import type {
  Envelope,
  EnvelopeSchema,
  LogBatch,
  RowBatch,
} from "../gen/keywire/state/v1/state_pb.ts";
import type { GuestConn } from "../guest-conn.ts";
import { ResetError, TooManyStreams } from "../mux/errors.ts";
import { CODE_REFUSED } from "../mux/frame.ts";
import type { Stream } from "../mux/stream.ts";
import {
  Failure,
  InvalidExchange,
  StateFull,
  Stopped,
  TooManyPending,
  Uncertain,
} from "./errors.ts";
import { type Hold, StreamGate } from "./gate.ts";
import { compareBytes, utf8Len, validName } from "./shared.ts";
import type { Row, RowChanges, Settings } from "./state.ts";
import {
  CODE_INVALID,
  CODE_SLOW,
  Conv,
  IncompleteExchange,
  MAX_VARIANT,
  rejection,
  VersionError,
} from "./wire.ts";

// RETRY_MS is how long a request that failed waits to start again on the
// same link.
const RETRY_MS = 1000;
const CODE_CANCEL = 0;

// testHooks are observation points for this package's tests, not part of
// its API: copied sees every copy a query, channel open or command takes
// of its caller's bytes.
export const testHooks: { copied?: ((copy: Uint8Array) => void) | undefined } = {};

function copyOf(b: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(b);
  testHooks.copied?.(copy);
  return copy;
}

// untilAborted runs work under an internal signal and settles as it does,
// or rejects with signal's reason as soon as signal aborts: dropped runs
// once then, the internal signal aborts with the same reason, which is
// all the waits inside work observe, and whatever work ends with
// afterwards goes to late, if given, and is otherwise discarded. It is a
// call's one listener on signal, removed on every settle path.
function untilAborted<T>(
  signal: AbortSignal,
  run: (inner: AbortSignal) => Promise<T>,
  dropped: () => void,
  late?: (v: T) => void,
): Promise<T> {
  const inner = new AbortController();
  return new Promise<T>((resolve, reject) => {
    let settled = false;
    const onAbort = () => {
      if (settled) return;
      settled = true;
      dropped();
      inner.abort(signal.reason);
      reject(signal.reason);
    };
    signal.addEventListener("abort", onAbort, { once: true });
    const work = run(inner.signal);
    work.then(
      (v) => {
        if (settled) return late?.(v);
        settled = true;
        signal.removeEventListener("abort", onAbort);
        resolve(v);
      },
      (e) => {
        if (settled) return;
        settled = true;
        signal.removeEventListener("abort", onAbort);
        reject(e);
      },
    );
  });
}

// RemoteHost is what a Remote needs of its State.
export interface RemoteHost {
  readonly settings: Settings;
  readonly stopped: Error | undefined;
  removed(r: Remote): void;
  links(key: Uint8Array): ExtensionLink[];
}

// Backoff is how a guest Remote waits between attempts to connect: from
// minMs (250) doubling to maxMs (30 s), jittered.
export interface Backoff {
  minMs?: number;
  maxMs?: number;
}

// GuestOptions tune a guest Remote (State.guest).
export interface GuestOptions {
  backoff?: Backoff;
  // onError receives dial and handshake failures. An ended share or an
  // incompatible Info answer closes the Remote.
  onError?: (error: unknown) => void;
}

// RemoteState is whether a Remote has a link to its Node: "waiting" for
// one, "connected" once the Node told of itself on one, and "closed",
// final, once closed.
export type RemoteState = "connected" | "waiting" | "closed";

// MAX_REMOTE_WATCHERS bounds the watch calls in effect on one Remote.
const MAX_REMOTE_WATCHERS = 64;

// NodeInfo is what a Node tells of itself on a link.
export interface NodeInfo {
  version: number;
  frameBound: number;
  outcomeEpoch: Uint8Array;
  outcomeAgeMs: number;
  maxOutcomes: number;
  maxName: number;
  maxValue: number;
  maxPayload: number;
  pageEntries: number;
  pageBytes: number;
  maxQueryArgs: number;
  maxQueryResult: number;
  maxChannelMessage: number;
  chunkSize: number;
  maxBlob: number;
}

// A command's result is what its handler set (Go Call.SetResult): empty
// if it set none or the Node predates results. A resend under the same id
// within the outcome window gets the same result. The Remote always sets
// it on an outcome it read from a Node; a value built by hand may omit it,
// which reads as no result.
export type CommandOutcome =
  | { accepted: true; result?: Uint8Array }
  | { accepted: false; code: string; message: string };

// OutcomeStatus is what reading a command's outcome back finds
// (spec/state.md, 2.4). Only "accepted" and "rejected" are definitive:
// "unknown" is not proof the command never runs.
export type OutcomeStatus =
  | { state: "unknown" | "pending"; epoch: Uint8Array }
  // result: as CommandOutcome's; always set on one read from a Node.
  | { state: "accepted"; epoch: Uint8Array; digest: Uint8Array; result?: Uint8Array }
  | { state: "rejected"; epoch: Uint8Array; digest: Uint8Array; code: string; message: string };

// PendingCommand is a command not yet answered, as the application keeps
// it across a restart.
export interface PendingCommand {
  id: Uint8Array;
  name: string;
  payload: Uint8Array;
  // sinceMs is the wall time it was first sent, or submitted if it never
  // was.
  sinceMs: number;
  // epoch is the outcome_epoch it was first sent under, if it was sent.
  epoch?: Uint8Array;
}

// MirrorCopy is a mirror as it stood once caught up: its rows and where in
// the Node's changes they stand, to start from again later.
export interface MirrorCopy {
  node: Uint8Array;
  collection: string;
  epoch: Uint8Array;
  seq: bigint;
  rows: Row[];
}

export interface LogHandler {
  // reset drops every entry received so far; the log continues at offset,
  // under epoch.
  reset?(offset: bigint, epoch: Uint8Array): void;
  // entries are the log's from offset on; synced says they reach its head
  // as the Node read it, the last of a catch-up sent in several. A batch
  // with no entries comes only synced: the log is empty, or the
  // subscription is caught up as it starts.
  entries(offset: bigint, entries: Uint8Array[], synced: boolean): void;
}

// FeedCursor is a reader's position in a feed: every entry up to seq, in
// the feed's life named by epoch, was read or withheld from it.
export interface FeedCursor {
  epoch: Uint8Array;
  seq: bigint;
}

// FeedEntry is one entry of a feed: its sequence number, the wall time
// it was appended in ms, and its data.
export interface FeedEntry {
  seq: bigint;
  timeMs: number;
  data: Uint8Array;
}

// FeedBatch is a reader's next entries of a feed.
export interface FeedBatch {
  // reset: the feed is not the one the cursor named (a new store, a
  // dropped feed, or no cursor yet): what the reader holds of it is gone,
  // and the entries follow from the feed's start.
  reset: boolean;
  // missed counts the entries retention dropped past the cursor before
  // the reader read them; never silent. The entries follow from the
  // feed's start.
  missed: bigint;
  // synced: cursor reaches the feed's head as the Node read it.
  synced: boolean;
  // entries are those the Node lets this device see, ascending; those it
  // withheld leave only a gap the cursor passes.
  entries: FeedEntry[];
  // cursor is where the reader is after the batch, to resume from.
  cursor: FeedCursor;
}

// FeedHandler is told of a feed subscription's batches, in order.
export interface FeedHandler {
  // reset drops every entry received so far: the feed starts over under
  // epoch, its entries following in the same batch and later ones.
  reset?(epoch: Uint8Array): void;
  // entries is called for every batch, after reset if the batch is one:
  // the entries, cursor where the subscription is after them, missed
  // the entries retention dropped before they were read (the entries
  // then follow from the feed's start), and synced whether cursor reaches
  // the feed's head. entries may be empty: the first batch, or one that
  // brings only news or moves the cursor past entries withheld.
  entries(
    entries: FeedEntry[],
    cursor: FeedCursor,
    info: { missed: bigint; synced: boolean },
  ): void;
  // stalled is told the Node cut the subscription off for taking no batch
  // within its FeedStall: it resumes from its cursor on its own.
  stalled?(): void;
}

// FeedOptions say where a feed subscription starts.
export interface FeedOptions {
  // from resumes after a cursor a batch gave; the feed's start, with a
  // reset, if absent.
  from?: FeedCursor;
}

// ReadBlobOptions say how to read a blob (Remote.readBlob).
export interface ReadBlobOptions {
  // variant is the form to read, the application's, at most MAX_VARIANT
  // bytes; empty for the blob as kept.
  variant?: Uint8Array;
  // from resumes a read: a chunk boundary (the from of an earlier read,
  // and the bytes taken from its stream since) of the blob with digest.
  // A Node whose blob is no longer that one fails "changed".
  from?: { offset: number; digest: Uint8Array };
  // maxSize refuses a larger blob before any byte (too_large); 1 to
  // limits.maxBlob, limits.maxBlob if absent.
  maxSize?: number;
}

// BlobRead is a blob being read: each chunk of stream is one whole blob
// chunk, verified against the blob's hash list, from from on. The stream
// errors with a Failure; cancelling it ends the read.
export interface BlobRead {
  readonly size: number;
  readonly digest: Uint8Array;
  readonly from: number;
  readonly stream: ReadableStream<Uint8Array>;
}

// BlobStreamSource is a blob to write as a stream of its bytes: open
// gives them from offset, a chunk boundary, to the end, in pieces of at
// most limits.chunkSize bytes each (a larger piece fails the write with a
// RangeError), so that a write holds one chunk and at most one piece. It
// is opened again for each pass: once from 0 to hash it, then from what
// the sink holds on each attempt.
export interface BlobStreamSource {
  readonly size: number;
  open(offset: number): ReadableStream<Uint8Array>;
}

export interface LogOptions {
  // tail limits a subscription to the last tail entries: the first one,
  // and one resuming further behind than that, which starts over there.
  tail?: number;
  // from resumes after entries already held, from offset under epoch; the
  // Node starts over, with a reset, if it no longer has them so.
  from?: { epoch: Uint8Array; offset: bigint };
}

// LogRange is a run of a log's entries from offset on.
export interface LogRange {
  epoch: Uint8Array;
  offset: bigint;
  entries: Uint8Array[];
}

// Channel carries messages both ways between this device and a channel
// the Node serves, until the link it was opened on is lost.
export interface Channel {
  send(data: Uint8Array): Promise<void>;
  // recv resolves with the next message, or null once the Node has ended
  // its side; it rejects with a Failure if the Node ended it with one.
  recv(): Promise<Uint8Array | null>;
  // close ends this side's sending.
  close(): Promise<void>;
  // abandon drops the channel at once, both ways.
  abandon(): void;
}

// Link is one connection to the Node a Remote speaks over.
interface Link {
  peer: Uint8Array;
  frameBound?: number;
  open(options?: StreamOptions): Stream;
  // gate schedules the streams opened on the link (StreamGate).
  gate: StreamGate;
  // usable says new work may take the link: false while its connection is
  // silent past its idle timeout and kept only for the streams it carries.
  // Absent, it always may.
  usable?(): boolean;
}

// COMPRESSIBLE are the requests whose answers the Node may compress, as
// its declarations say (spec/state.md, 5.5): their streams ask for
// compression, which takes effect only where the connection can.
const COMPRESSIBLE = new Set([
  "subscribe",
  "subscribeLog",
  "readLog",
  "readBlob",
  "query",
  "openChannel",
  "subscribeFeed",
  "readFeed",
]);

// LONG_LIVED are the requests whose streams last until closed; the rest
// end with their answer (StreamGate).
const LONG_LIVED = new Set(["subscribe", "subscribeLog", "subscribeFeed", "openChannel"]);

// refusedOpen says e is the Node refusing a stream as it opened: it holds
// as many on the connection as it takes, and ran nothing of it.
const refusedOpen = (e: unknown) => e instanceof ResetError && e.remote && e.code === CODE_REFUSED;

// openFor opens a stream on link for a request of body: asking for
// compression where its answers may be compressed, and with this side's
// writes (the request, channel messages) always plain.
function openFor(link: Link, body: Body): Stream {
  const st = link.open({ compress: COMPRESSIBLE.has(body?.case ?? "") });
  st.setWriteCompression(false);
  return st;
}

type Body = MessageInitShape<typeof EnvelopeSchema>["body"];

const sameBytes = (a: Uint8Array | undefined, b: Uint8Array | undefined) =>
  !!a && !!b && compareBytes(a, b) === 0;

// commandResult is an accepted command's result, refused past this
// device's maxCommandResult: the command ran, so the outbox makes it
// uncertain, as any answer breaking the protocol.
function commandResult(r: Uint8Array, most: number): Uint8Array {
  if (r.length > most) throw new InvalidExchange("a command result past maxCommandResult");
  return r;
}

function failureOf(env: Envelope): Failure | undefined {
  if (env.body.case !== "failure") return undefined;
  const { code, message } = rejection(env.body.value.code, env.body.value.message);
  return new Failure(code, message);
}

// request opens a stream on link, sends body, and reads the first answer:
// a Failure becomes one. signal aborting while it waits for a place on the
// link takes it out of the queue: nothing is opened or sent.
async function request(
  link: Link,
  s: Settings,
  body: Body,
  opened?: (st: Stream) => void,
  signal?: AbortSignal,
): Promise<{ conv: Conv; first: Envelope }> {
  const long = LONG_LIVED.has(body?.case ?? "");
  // Channels are opened at a caller's will, the rest under bounds of their
  // own: theirs bounds how many wait for a place.
  const most = body?.case === "openChannel" ? s.maxWaitingQueries : undefined;
  for (;;) {
    const hold = await link.gate.wait(long, signal, most);
    if (signal?.aborted) {
      hold.release();
      throw signal.reason;
    }
    let stream: Stream;
    try {
      stream = openFor(link, body);
    } catch (e) {
      if (e instanceof TooManyStreams && hold.refused()) continue;
      hold.release();
      throw e;
    }
    hold.bind(stream);
    opened?.(stream);
    try {
      // During fallback, queued requests still need this link's last accepted bound.
      const bound = body?.case === "info" ? s.frameBound : link.frameBound;
      return await exchange(stream, s, body, bound);
    } catch (e) {
      // Refused for a place on the connection: it waits for one again.
      if (refusedOpen(e) && hold.refused()) continue;
      throw e;
    }
  }
}

async function exchange(
  stream: Stream,
  s: Settings,
  body: Body,
  bound = s.frameBound,
): Promise<{ conv: Conv; first: Envelope }> {
  const conv = new Conv(stream, bound, s.closed);
  try {
    await conv.send(body);
    let first: Envelope | null;
    try {
      first = await conv.recv();
    } catch (e) {
      // A Node of another version answers in its own: its Failure says
      // which versions it speaks (spec/state.md, 5.1).
      const f = e instanceof VersionError && e.env.version !== 0 ? e.env.body : undefined;
      if (f?.case === "failure" && f.value.code === "version") {
        const { code, message } = rejection(f.value.code, f.value.message);
        throw new Failure(code, message, [...f.value.supported]);
      }
      throw e;
    }
    if (first === null) throw new IncompleteExchange("no answer");
    const f = failureOf(first);
    if (f) throw f;
    return { conv, first };
  } catch (e) {
    stream.reset(CODE_CANCEL);
    throw e;
  }
}

// once asks body and returns the answer, ending the stream.
async function once(
  link: Link,
  s: Settings,
  body: Body,
  opened?: (st: Stream) => void,
  signal?: AbortSignal,
): Promise<Envelope> {
  const { conv, first } = await request(link, s, body, opened, signal);
  conv.stream.reset(CODE_CANCEL);
  return first;
}

const num = (b: bigint) =>
  b > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(b);

async function askInfo(link: Link, s: Settings): Promise<NodeInfo> {
  const env = await once(link, s, { case: "info", value: {} });
  if (env.body.case !== "infoResult") throw new InvalidExchange("not an info answer");
  const m = env.body.value;
  if (m.outcomeEpoch.length !== 16 || m.versions.length === 0 || m.frameBound < 65536n)
    throw new InvalidExchange("a malformed info answer");
  if (m.frameBound > BigInt(s.frameBound))
    throw new InvalidExchange(
      `the Node's frame bound ${m.frameBound} exceeds this device's ${s.frameBound}`,
    );
  return {
    version: m.versions[0]!,
    frameBound: Number(m.frameBound),
    outcomeEpoch: m.outcomeEpoch,
    outcomeAgeMs: num(m.outcomeAgeMs),
    maxOutcomes: num(m.maxOutcomes),
    maxName: num(m.maxName),
    maxValue: num(m.maxValue),
    maxPayload: num(m.maxPayload),
    pageEntries: num(m.pageEntries),
    pageBytes: num(m.pageBytes),
    maxQueryArgs: num(m.maxQueryArgs),
    maxQueryResult: num(m.maxQueryResult),
    maxChannelMessage: num(m.maxChannelMessage),
    chunkSize: num(m.chunkSize),
    maxBlob: num(m.maxBlob),
  };
}

// Remote is one Node as this device follows it: its mirrors, log
// subscriptions and outbox restart on every new link to it.
export class Remote {
  readonly #host: RemoteHost;
  readonly #s: Settings;
  // key is the Node's static key, for a Remote from node().
  readonly key: Uint8Array | undefined;
  readonly #connect: (() => Promise<GuestConn>) | undefined;
  readonly #backoff: Required<Backoff>;
  readonly #onError: ((error: unknown) => void) | undefined;
  readonly #watchers = new Set<(state: RemoteState) => void>();
  #told: RemoteState = "waiting";
  #error: unknown;
  #closed = false;
  #link: Link | undefined;
  #pending: { link: Link } | undefined;
  #info: NodeInfo | undefined;
  #ext = new Map<ExtensionLink, Link>();
  #guest: GuestConn | undefined;
  #wake: (() => void) | undefined;
  // delay is a guest Remote's next wait after a failed attempt.
  #delay = 0;
  readonly #subs = new Set<Subscription>();
  #mirrors = 0;
  #logs = 0;
  #feeds = 0;
  readonly outbox: Outbox;
  readonly #queries: Queue;
  readonly #reads: Queue;
  readonly #writes: Queue;
  readonly #waiters = new Set<(l: Link | undefined) => void>();
  // blobs are the blob reads and writes in progress, ended by close.
  readonly #blobs = new Set<{ stop(e: Error): void }>();
  #channelsWaiting = 0;
  // usableTimer checks again a current link found overdue.
  #usableTimer: ReturnType<typeof setTimeout> | undefined;

  constructor(
    host: RemoteHost,
    key: Uint8Array | undefined,
    connect: (() => Promise<GuestConn>) | undefined,
    opts: GuestOptions = {},
  ) {
    this.#host = host;
    this.#s = host.settings;
    this.key = key;
    this.#connect = connect;
    const { backoff, onError } = opts;
    if (onError !== undefined && typeof onError !== "function")
      throw new TypeError("keywire: onError is a function");
    this.#onError = onError;
    const minMs = backoff?.minMs ?? 250;
    const maxMs = backoff?.maxMs ?? 30_000;
    if (!Number.isSafeInteger(minMs) || !Number.isSafeInteger(maxMs) || minMs < 1 || maxMs < minMs)
      throw new RangeError("keywire: a backoff is 1 ms or more, its most no less than its least");
    this.#backoff = { minMs, maxMs };
    this.outbox = new Outbox(this.#s, () => this.#current());
    this.#queries = new Queue(this.#s.maxQuerying, this.#s.maxWaitingQueries, this);
    this.#reads = new Queue(this.#s.maxReading, this.#s.maxWaitingReads, this);
    this.#writes = new Queue(this.#s.maxWriting, this.#s.maxWaitingWrites, this);
    if (connect) void this.#dial();
  }

  get state(): RemoteState {
    if (this.#closed) return "closed";
    return this.#current() ? "connected" : "waiting";
  }

  // error is why the Remote closed itself, as the end of a guest's share;
  // while open, a Failure "version" from a Node of another version, with
  // the versions it speaks, until a link's Info succeeds; else undefined.
  get error(): unknown {
    return this.#error;
  }

  // versionFailure is the Failure a Node of another version answered, while
  // it stands.
  versionFailure(): Failure | undefined {
    const e = this.#error;
    return !this.#closed && e instanceof Failure && e.code === "version" ? e : undefined;
  }

  // watch calls f with the state now and after each change, until the
  // returned function is called; "closed" is the last call. At most 64
  // watch a Remote at once; what f throws is dropped.
  watch(f: (state: RemoteState) => void): () => void {
    if (typeof f !== "function") throw new TypeError("keywire: f is a function");
    if (this.#watchers.size >= MAX_REMOTE_WATCHERS)
      throw new RangeError("keywire: too many watchers of a Remote");
    this.#watchers.add(f);
    this.#call(f, this.state);
    return () => {
      this.#watchers.delete(f);
    };
  }

  // watchPending calls f with copies of the pending commands now and after
  // each change to the outbox, as Outbox.watch: a command is first sent
  // only once what f returned for its epoch settled. At most 16 at once.
  watchPending(f: PendingWatcher): () => void {
    return this.outbox.watch(f);
  }

  // wake has a guest Remote waiting out its backoff try to connect now,
  // from its least wait again; on any other Remote it does nothing.
  wake(): void {
    this.#delay = this.#backoff.minMs;
    this.#wake?.();
  }

  #call(f: (state: RemoteState) => void, state: RemoteState): void {
    try {
      f(state);
    } catch {
      // A watcher's failure is its own.
    }
  }

  // #changed tells the watchers of a change of state, or with again of one
  // of error.
  #changed(again = false): void {
    const now = this.state;
    if (now === this.#told && !again) return;
    this.#told = now;
    for (const f of [...this.#watchers]) {
      // A watcher changed the state again: that round told the rest.
      if (this.#told !== now) return;
      this.#call(f, now);
    }
    if (now === "closed") this.#watchers.clear();
  }

  // info is what the Node told of itself on the current link.
  info(): NodeInfo | undefined {
    return this.#info && { ...this.#info, outcomeEpoch: new Uint8Array(this.#info.outcomeEpoch) };
  }

  #current(): { link: Link; info: NodeInfo } | undefined {
    // An overdue link takes no new work; the Client's next one is adopted
    // as it is made, and what the old one carries goes on meanwhile.
    if (!this.#link || !this.#info) return undefined;
    if (this.#link.usable?.() === false) {
      this.#awaitUsable(this.#link);
      return undefined;
    }
    return { link: this.#link, info: this.#info };
  }

  // #awaitUsable checks link, found overdue, until it is usable again, no
  // longer the current one, or the Remote closes. Nothing tells of a link
  // heard from again: the work it refused meanwhile goes on it then, as
  // on a new link. One check at a time.
  #awaitUsable(link: Link): void {
    if (this.#usableTimer !== undefined || this.#closed) return;
    const tick = () => {
      this.#usableTimer = undefined;
      if (this.#closed || this.#link !== link || !this.#info) return;
      if (link.usable?.() === false) {
        this.#usableTimer = setTimeout(tick, RETRY_MS);
        return;
      }
      this.outbox.start(link, this.#info);
      for (const w of [...this.#waiters]) w(link);
      this.#changed();
    };
    this.#usableTimer = setTimeout(tick, RETRY_MS);
  }

  // linked is told of a link the State's extension runs on to this Node.
  linked(ext: ExtensionLink): void {
    if (this.#closed) return;
    const link: Link = {
      peer: ext.peer,
      open: (o) => ext.openStream(o),
      usable: () => ext.overdue?.() !== true,
      gate: new StreamGate(),
    };
    this.#ext.set(ext, link);
    this.#adopt(link);
  }

  unlinked(ext: ExtensionLink): void {
    const link = this.#ext.get(ext);
    this.#ext.delete(ext);
    if (!link) return;
    this.#drop(link);
    // Another link still up takes over.
    const next = [...this.#ext.values()].at(-1);
    if (next && !this.#link && !this.#pending) this.#adopt(next);
  }

  #drop(link: Link): void {
    link.gate.close();
    if (this.#pending?.link === link) {
      this.#pending = undefined;
      this.#wake?.();
    }
    if (this.#link === link) {
      this.#link = undefined;
      this.#info = undefined;
      this.#changed();
    }
  }

  // #adopt asks the Node of itself on link, then makes it the current one.
  #adopt(link: Link): void {
    this.#wake?.();
    // A superseded link can be selected again before its old Info settles.
    const adoption = { link };
    this.#pending = adoption;
    void (async () => {
      let delay = this.#backoff.minMs;
      for (;;) {
        if (this.#closed || this.#pending !== adoption) return;
        try {
          const info = await askInfo(link, this.#s);
          if (this.#closed || this.#pending !== adoption) return;
          this.#pending = undefined;
          link.frameBound = info.frameBound;
          this.#link = link;
          this.#info = info;
          if (this.versionFailure()) this.#error = undefined;
          break;
        } catch (e) {
          if (this.#closed || this.#pending !== adoption) return;
          if (e instanceof InvalidExchange && !(e instanceof IncompleteExchange)) {
            this.#pending = undefined;
            if (this.#current()) return;
            this.#error = e;
            this.#report(e);
            this.close();
            return;
          }
          if (e instanceof Failure && e.code === "version") {
            // A Node of another version: told, and tried again on the
            // backoff, as it may be updated meanwhile; never closed for it.
            this.#error = e;
            this.#changed(true);
            for (const w of [...this.#waiters]) w(undefined);
            if (this.#pending !== adoption) return;
            if (this.#connect) {
              this.#report(e);
              // A guest dials again, on its backoff.
              if (this.#pending === adoption) this.#pending = undefined;
              this.#guest?.close();
              return;
            }
            await this.#sleep(delay);
            delay = Math.min(delay * 2, this.#backoff.maxMs);
            continue;
          }
          await sleep(RETRY_MS);
        }
      }
      for (const s of this.#subs) s.start(link);
      this.outbox.start(link, this.#info!);
      for (const w of [...this.#waiters]) w(link);
      // Last: a watcher may close the Remote, or the link may be lost, as
      // it is told.
      this.#changed();
    })();
  }

  #report(error: unknown): void {
    try {
      this.#onError?.(error);
    } catch {
      // The hook's failure is its own.
    }
  }

  async #dial(): Promise<void> {
    this.#delay = this.#backoff.minMs;
    while (!this.#closed) {
      let conn: GuestConn;
      try {
        conn = await this.#connect!();
      } catch (e) {
        if (this.#closed) return;
        this.#report(e);
        if (this.#closed) return;
        if (e instanceof KeywireError && e.code === "share-ended") {
          // No attempt can mend it: the share is gone.
          this.#error = e;
          this.close();
          return;
        }
        const delay = this.#delay;
        this.#delay = Math.min(delay * 2, this.#backoff.maxMs);
        await this.#sleep(delay);
        continue;
      }
      if (this.#closed) {
        conn.close();
        return;
      }
      this.#guest = conn;
      const service = this.#s.service;
      const link: Link = {
        peer: conn.peer,
        open: (o) => conn.openExtensionStream(service, o),
        usable: () => !conn.overdue,
        gate: new StreamGate(),
      };
      // Silent past its idle timeout and kept only for the streams it
      // carries, the connection takes no new work: the Remote dials again,
      // and it goes away, to end once what it carries does.
      const overdue = Promise.withResolvers<void>();
      conn.onOverdue(() => overdue.resolve());
      this.#adopt(link);
      await Promise.race([conn.closed, overdue.promise]);
      this.#drop(link);
      this.#guest = undefined;
      if (conn.overdue) conn.goAway();
      if (this.#closed) return;
      if (this.versionFailure()) {
        // The Node answered in another version: back off, as from a
        // failed attempt.
        const delay = this.#delay;
        this.#delay = Math.min(delay * 2, this.#backoff.maxMs);
        await this.#sleep(delay);
        continue;
      }
      this.#delay = this.#backoff.minMs;
      await this.#sleep(this.#delay);
    }
  }

  // #sleep waits about ms, jittered so that guests do not reconnect in step.
  #sleep(ms: number): Promise<void> {
    return new Promise((resolve) => {
      const done = () => {
        clearTimeout(t);
        this.#wake = undefined;
        resolve();
      };
      const t = setTimeout(done, ms * (0.5 + Math.random() / 2));
      this.#wake = done;
    });
  }

  // nextLink resolves with the current link, or the next within
  // connectWaitMs, or undefined.
  // signal aborting ends the wait at once, with undefined.
  nextLink(signal?: AbortSignal): Promise<{ link: Link; info: NodeInfo } | undefined> {
    const now = this.#current();
    if (now || this.#closed || this.versionFailure() || signal?.aborted)
      return Promise.resolve(now);
    return new Promise((resolve) => {
      const done = (l: Link | undefined) => {
        clearTimeout(timer);
        this.#waiters.delete(done);
        signal?.removeEventListener("abort", aborted);
        resolve(l && this.#current());
      };
      const aborted = () => done(undefined);
      const timer = setTimeout(() => done(undefined), this.#s.connectWaitMs);
      this.#waiters.add(done);
      signal?.addEventListener("abort", aborted, { once: true });
    });
  }

  linkIs(link: Link): boolean {
    return this.#link === link;
  }

  #check(): void {
    if (this.#closed) throw new Stopped("the Remote is closed");
    if (this.#host.stopped) throw new Stopped(this.#host.stopped);
  }

  // mirror mirrors collection, starting from copy if given.
  mirror(collection: string, onChange?: (c: RowChanges) => void, copy?: MirrorCopy): Mirror {
    this.#check();
    if (!validName(collection, this.#s.limits.maxName))
      throw new RangeError("keywire: a collection name is a name (spec/state.md, 2.1)");
    if (this.#mirrors >= this.#s.maxMirrors)
      throw new StateFull(`at most ${this.#s.maxMirrors} mirrors per Remote`);
    const m = new Mirror(this, this.#s, collection, onChange, copy);
    this.#mirrors++;
    return this.#add(m);
  }

  // log follows log, from its start or as opts says.
  log(name: string, handler: LogHandler, opts: LogOptions = {}): LogSubscription {
    this.#check();
    if (!validName(name, this.#s.limits.maxName))
      throw new RangeError("keywire: a log name is a name (spec/state.md, 2.1)");
    if (this.#logs >= this.#s.maxLogs)
      throw new StateFull(`at most ${this.#s.maxLogs} log subscriptions per Remote`);
    const l = new LogSubscription(this, this.#s, name, handler, opts);
    this.#logs++;
    return this.#add(l);
  }

  // feed follows feed from its start, or after opts.from, resuming from
  // its cursor on every new link and after the Node cut it off for
  // stalling. The Node's refusal ends it, in error: a Failure (forbidden,
  // not_found), or an InvalidExchange from a Node that knows no feeds and
  // resets the request as malformed (code 0).
  feed(name: string, handler: FeedHandler, opts: FeedOptions = {}): FeedSubscription {
    this.#check();
    if (!validName(name, this.#s.limits.maxName))
      throw new RangeError("keywire: a feed name is a name (spec/state.md, 2.1)");
    if (typeof handler?.entries !== "function")
      throw new TypeError("keywire: a feed handler has entries");
    if (this.#feeds >= this.#s.maxFeeds)
      throw new StateFull(`at most ${this.#s.maxFeeds} feed subscriptions per Remote`);
    const f = new FeedSubscription(this, this.#s, name, handler, feedCursor(opts.from));
    this.#feeds++;
    return this.#add(f);
  }

  // readFeed reads once the entries of feed after from (undefined: from its
  // start) that the Node lets this device see, looking at at most limit
  // entries, 1 to limits.pageEntries: the batch may hold fewer, even none,
  // its cursor past those withheld. Read on from its cursor until synced.
  // It fails while there is no link.
  async readFeed(feed: string, from: FeedCursor | undefined, limit: number): Promise<FeedBatch> {
    this.#check();
    if (!validName(feed, this.#s.limits.maxName))
      throw new RangeError("keywire: a feed name is a name (spec/state.md, 2.1)");
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > this.#s.limits.pageEntries)
      throw new RangeError(`keywire: a feed read takes 1 to ${this.#s.limits.pageEntries} entries`);
    const cur = feedCursor(from);
    const c = this.#current();
    if (!c) throw new Failure("unreachable", "not connected to the Node");
    return readFeed(c.link, this.#s, feed, cur, limit);
  }

  #add<S extends Subscription>(s: S): S {
    this.#subs.add(s);
    if (this.#link) s.start(this.#link);
    return s;
  }

  // remove forgets a closed subscription.
  remove(s: Subscription): void {
    if (!this.#subs.delete(s)) return;
    if (s instanceof Mirror) this.#mirrors--;
    else if (s instanceof FeedSubscription) this.#feeds--;
    else this.#logs--;
  }

  // readLog reads, once, up to limit entries of log just before before,
  // under epoch, in log order: fewer when the log starts later. The Node
  // sends them in pages, the latest first. It fails with Failure "stale"
  // once the log has moved to another epoch, and while there is no link.
  async readLog(log: string, epoch: Uint8Array, before: bigint, limit: number): Promise<LogRange> {
    this.#check();
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > this.#s.limits.pageEntries)
      throw new RangeError(`keywire: a log read takes 1 to ${this.#s.limits.pageEntries} entries`);
    const c = this.#current();
    if (!c) throw new Failure("unreachable", "not connected to the Node");
    return readLog(c.link, this.#s, log, new Uint8Array(epoch), before, limit);
  }

  // readBlob reads blob name, verified chunk by chunk (spec/state.md,
  // 2.9): it resolves once the Node's head and hash list are verified, with
  // the stream of the blob's chunks. A lost link is asked again on the next,
  // from the first chunk not yet queued; reads are a few at a time
  // (maxReading), each holding its slot until its stream ends.
  readBlob(name: string, opts: ReadBlobOptions = {}): Promise<BlobRead> {
    try {
      this.#check();
    } catch (e) {
      return Promise.reject(e);
    }
    const l = this.#s.limits;
    const variant = opts.variant ?? new Uint8Array(0);
    if (!(variant instanceof Uint8Array) || variant.length > MAX_VARIANT)
      return Promise.reject(
        new RangeError(`keywire: a blob variant is at most ${MAX_VARIANT} bytes`),
      );
    const maxSize = opts.maxSize ?? l.maxBlob;
    if (!Number.isSafeInteger(maxSize) || maxSize < 1 || maxSize > l.maxBlob)
      return Promise.reject(new RangeError(`keywire: a blob read takes 1 to ${l.maxBlob} bytes`));
    let from = 0;
    let digest: Uint8Array | undefined;
    if (opts.from !== undefined) {
      from = opts.from.offset;
      if (
        !Number.isSafeInteger(from) ||
        from < 0 ||
        !(opts.from.digest instanceof Uint8Array) ||
        opts.from.digest.length !== 32
      )
        return Promise.reject(
          new RangeError("keywire: a blob read resumes from an offset of a blob of 32-byte digest"),
        );
      digest = new Uint8Array(opts.from.digest);
    }
    const r = new BlobReader(this.#s, name, new Uint8Array(variant), from, digest, maxSize);
    this.#blobs.add(r);
    this.#reads
      .ask((link) => r.attempt(link))
      .then(
        () => {},
        (e) => r.fail(e),
      )
      .finally(() => this.#blobs.delete(r));
    return r.head;
  }

  // writeBlob gives the Node a blob under prefix and resolves with its name
  // for it. source is kept, not copied: a Blob (a File too) is read with
  // slice, a BlobStreamSource opened when its bytes are needed. Once it has
  // one of maxWriting slots, the source is hashed once; then each attempt
  // sends only what the sink does not hold, again while the Node is busy
  // or once a link is lost. A source that changed fails "changed".
  writeBlob(prefix: string, source: Blob | BlobStreamSource): Promise<string> {
    try {
      this.#check();
    } catch (e) {
      return Promise.reject(e);
    }
    let size: number;
    if (isBlob(source)) size = source.size;
    else if (
      source &&
      typeof (source as BlobStreamSource).open === "function" &&
      Number.isSafeInteger((source as BlobStreamSource).size) &&
      (source as BlobStreamSource).size >= 0
    )
      size = (source as BlobStreamSource).size;
    else
      return Promise.reject(
        new TypeError("keywire: a blob is a Blob, or a source of a size and an open"),
      );
    if (size > this.#s.limits.maxBlob)
      return Promise.reject(new Failure("too_large", "the blob is larger than maxBlob"));
    const w = new BlobWriter(this.#s, prefix, source, size);
    this.#blobs.add(w);
    return this.#writes.ask((link) => w.attempt(link)).finally(() => this.#blobs.delete(w));
  }

  // query asks the Node the query name of args and resolves with its
  // answer. args is copied as it is accepted; a query only reads, so it is
  // asked again while the Node is busy or once a link is lost, and with no
  // link waits connectWaitMs for one. The copy is zeroed and dropped once
  // the query settles, answered, failed or aborted; the frames already
  // handed to the transport are not the Remote's to zero.
  //
  // opts.signal aborting rejects with its reason: already aborted, at
  // once, with nothing copied, queued or opened; later, the stream if one
  // is open is reset, the copy of args is zeroed and dropped, and an answer
  // that comes after is discarded. Once args were written, the Node may
  // still have run the query: abort promises only that this device holds
  // no copy and delivers no answer.
  query(name: string, args: Uint8Array, opts: { signal?: AbortSignal } = {}): Promise<Uint8Array> {
    try {
      this.#check();
    } catch (e) {
      return Promise.reject(e);
    }
    const { signal } = opts;
    if (signal?.aborted) return Promise.reject(signal.reason);
    if (args.length > this.#s.limits.maxQueryArgs)
      return Promise.reject(
        new RangeError(`keywire: query args are at most ${this.#s.limits.maxQueryArgs} bytes`),
      );
    let copy: Uint8Array | undefined = copyOf(args);
    let stream: Stream | undefined;
    const drop = () => {
      copy?.fill(0);
      copy = undefined;
    };
    // The copy lasts while the query is asked, again too, and is dropped
    // once it settled, however.
    const work = (inner?: AbortSignal) =>
      this.#queries
        .ask(async (link) => {
          if (!copy) throw inner?.reason;
          const env = await once(
            link,
            this.#s,
            { case: "query", value: { name, args: copy } },
            (st) => {
              stream = st;
            },
            inner,
          );
          if (
            env.body.case !== "queryResult" ||
            env.body.value.data.length > this.#s.limits.maxQueryResult
          )
            throw new InvalidExchange("not a query answer");
          return env.body.value.data;
        }, inner)
        .finally(drop);
    if (!signal) return work();
    return untilAborted(signal, work, () => {
      drop();
      stream?.reset(CODE_CANCEL);
      stream = undefined;
    });
  }

  // outcome reads back the outcome of this device's command id without
  // sending its payload. It only reads, so it is asked again like a query;
  // the outbox does not use it. Within the outcome window a resend under
  // the same id remains the way to settle a command.
  outcome(id: Uint8Array): Promise<OutcomeStatus> {
    try {
      this.#check();
    } catch (e) {
      return Promise.reject(e);
    }
    if (id.length !== 16)
      return Promise.reject(new RangeError("keywire: a command id is 16 bytes"));
    const copy = new Uint8Array(id);
    return this.#queries.ask(async (link) => {
      const env = await once(link, this.#s, { case: "readOutcome", value: { id: copy } });
      if (env.body.case !== "outcomeResult") throw new InvalidExchange("not an outcome result");
      const r = env.body.value;
      if (r.outcomeEpoch.length !== 16) throw new InvalidExchange("an outcome epoch is 16 bytes");
      const o = r.outcome;
      if (o.case === "pending" || o.case === "unknown") {
        if (r.digest.length !== 0) throw new InvalidExchange("a digest with no outcome");
        return { state: o.case, epoch: r.outcomeEpoch };
      }
      if (r.digest.length !== 32) throw new InvalidExchange("a command digest is 32 bytes");
      if (o.case === "accepted")
        return {
          state: "accepted",
          epoch: r.outcomeEpoch,
          digest: r.digest,
          result: commandResult(o.value.result, this.#s.limits.maxCommandResult),
        };
      if (o.case === "rejected")
        return {
          state: "rejected",
          epoch: r.outcomeEpoch,
          digest: r.digest,
          ...rejection(o.value.code, o.value.message),
        };
      throw new InvalidExchange("an outcome result with no outcome");
    });
  }

  // openChannel opens channel name with payload on the link there is, or
  // the next. The channel ends with that link. payload is copied, and the
  // copy zeroed and dropped once the open settles: opened, before the
  // channel is handed out, refused, failed or aborted; the frames already
  // handed to the transport are not the Remote's to zero.
  //
  // opts.signal aborting before the channel is open rejects with its
  // reason: already aborted, at once, with nothing copied or opened;
  // later, the stream if one is open is reset, the copy of payload is
  // zeroed and dropped, and a channel opened after is abandoned, never
  // handed out. Once payload was written, the Node's handler may still
  // have started: abort promises only that this device holds no copy and
  // hands out no channel. An open channel is ended with its abandon.
  async openChannel(
    name: string,
    payload: Uint8Array,
    opts: { signal?: AbortSignal } = {},
  ): Promise<Channel> {
    this.#check();
    const { signal } = opts;
    if (signal?.aborted) throw signal.reason;
    if (payload.length > this.#s.limits.maxPayload)
      throw new RangeError(
        `keywire: a channel payload is at most ${this.#s.limits.maxPayload} bytes`,
      );
    if (this.#channelsWaiting >= this.#s.maxWaitingQueries && !this.#current())
      throw new Failure("busy", "too many channels are waiting for a link");
    let copy: Uint8Array | undefined = copyOf(payload);
    let stream: Stream | undefined;
    const drop = () => {
      copy?.fill(0);
      copy = undefined;
    };
    // The copy is dropped once the open settled, however: opened, before
    // the channel is handed out, refused or failed.
    const work = async (inner?: AbortSignal) => {
      try {
        this.#channelsWaiting++;
        let c: Awaited<ReturnType<Remote["nextLink"]>>;
        try {
          c = await this.nextLink(inner);
        } finally {
          this.#channelsWaiting--;
        }
        if (!copy) throw inner?.reason;
        if (!c) throw new Failure("unreachable", "not connected to the Node");
        return await openChannel(
          c.link,
          this.#s,
          name,
          copy,
          (st) => {
            stream = st;
          },
          inner,
        );
      } finally {
        drop();
      }
    };
    if (!signal) return work();
    return untilAborted(
      signal,
      work,
      () => {
        drop();
        stream?.reset(CODE_CANCEL);
        stream = undefined;
      },
      (ch) => ch.abandon(),
    );
  }

  // command resolves with the Node's answer, however many links that takes,
  // or rejects with Uncertain (spec/state.md, 2.4). payload is copied; the
  // outbox keeps the copy while it may send it again, and zeroes and drops
  // it once the command settles, however (accepted, rejected, Uncertain,
  // failed, withdrawn or aborted). pendingCommands hands out copies of
  // their own, never touched. The frames already handed to the transport
  // are not the Remote's to zero.
  command(
    name: string,
    payload: Uint8Array = new Uint8Array(0),
    opts: { signal?: AbortSignal } = {},
  ): Promise<CommandOutcome> {
    try {
      this.#check();
    } catch (e) {
      return Promise.reject(e);
    }
    return this.outbox.submit(name, payload, opts.signal, undefined);
  }

  // resume submits again a command kept from before a restart, under its
  // id and its age, checked like a new one.
  resume(p: PendingCommand, opts: { signal?: AbortSignal } = {}): Promise<CommandOutcome> {
    try {
      this.#check();
    } catch (e) {
      return Promise.reject(e);
    }
    return this.outbox.submit(p.name, p.payload, opts.signal, p);
  }

  // pendingCommands are copies of every command not yet answered.
  pendingCommands(): PendingCommand[] {
    return this.outbox.pending();
  }

  // withdraw stops sending the command under id, which then rejects; one
  // already on its way may still reach the Node.
  withdraw(id: Uint8Array): void {
    this.outbox.withdraw(id);
  }

  // close ends the Remote's mirrors, logs and outbox, and frees its slot.
  close(): void {
    if (this.#closed) return;
    this.#closed = true;
    clearTimeout(this.#usableTimer);
    this.#usableTimer = undefined;
    for (const s of [...this.#subs]) s.close();
    for (const link of this.#ext.values()) link.gate.close();
    this.#ext.clear();
    this.#link?.gate.close();
    this.#pending?.link.gate.close();
    const stopped = new Stopped("the Remote is closed");
    for (const b of [...this.#blobs]) b.stop(stopped);
    this.#blobs.clear();
    this.outbox.close();
    for (const w of [...this.#waiters]) w(undefined);
    this.#link = undefined;
    this.#pending = undefined;
    this.#info = undefined;
    this.#guest?.close();
    this.#wake?.();
    this.#host.removed(this);
    this.#changed();
  }

  get closed(): boolean {
    return this.#closed;
  }
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// Subscription is a request that lasts until closed: it restarts on every
// link, resuming from what it has already received.
export abstract class Subscription {
  readonly #remote: Remote;
  protected readonly s: Settings;
  #stream: Stream | undefined;
  #link: Link | undefined;
  #closed = false;
  #error: Error | undefined;
  #retry: ReturnType<typeof setTimeout> | undefined;
  // #waiting stops the wait for a place on #link (StreamGate), while it
  // waits; #yielded marks a stream ended to give its place to a request.
  #waiting: (() => void) | undefined;
  #yielded = false;

  constructor(remote: Remote, s: Settings) {
    this.#remote = remote;
    this.s = s;
  }

  // error is set once the Node refuses the subscription, or it failed past
  // its limits; it then stops.
  get error(): Error | undefined {
    return this.#error;
  }

  protected abstract request(): Body;
  protected abstract apply(env: Envelope, link: Link): void;
  protected linkedTo(_link: Link): void {}
  // interrupted is told why a stream ended before the subscription
  // resumes; an error it returns ends the subscription with it instead.
  protected interrupted(_e: unknown): Error | undefined {
    return undefined;
  }

  start(link: Link): void {
    if (this.#closed || this.#error || !this.#remote.linkIs(link)) return;
    if (this.#link === link && (this.#stream || this.#waiting)) return;
    clearTimeout(this.#retry);
    this.#waiting?.();
    this.#waiting = undefined;
    this.#link = link;
    // A replacement can arrive before the old stream drains.
    this.#stream?.reset(CODE_CANCEL);
    this.#stream = undefined;
    this.linkedTo(link);
    this.#queue(link);
  }

  // #queue opens the stream once the link's gate has a place for it.
  #queue(link: Link): void {
    let done = false;
    const stop = link.gate.admit(
      true,
      (hold) => {
        done = true;
        this.#waiting = undefined;
        if (this.#closed || this.#error || this.#link !== link || !this.#remote.linkIs(link)) {
          hold.release();
          return;
        }
        let st: Stream;
        try {
          st = openFor(link, this.request());
        } catch (e) {
          if (e instanceof TooManyStreams && hold.refused()) this.#queue(link);
          else {
            hold.release();
            this.#again(link);
          }
          return;
        }
        hold.bind(st);
        this.#stream = st;
        void this.#pump(link, st, hold);
      },
      // A gone link starts every subscription again on the next.
      () => {
        done = true;
        this.#waiting = undefined;
      },
      () => this.#yield(),
    );
    if (!done) this.#waiting = stop;
  }

  // #yield ends the stream to give its place to a request; it starts
  // again behind it.
  #yield(): void {
    if (!this.#stream) return;
    this.#yielded = true;
    this.#stream.reset(CODE_CANCEL);
  }

  protected fail(e: Error): void {
    this.#error = e;
    this.#stream?.reset(CODE_CANCEL);
  }

  close(): void {
    if (this.#closed) return;
    this.#closed = true;
    clearTimeout(this.#retry);
    this.#waiting?.();
    this.#waiting = undefined;
    this.#stream?.reset(CODE_CANCEL);
    this.#remote.remove(this);
  }

  async #pump(link: Link, st: Stream, hold: Hold): Promise<void> {
    const conv = new Conv(st, link.frameBound ?? this.s.frameBound, this.s.closed);
    let heard = false;
    let refused = false;
    try {
      await conv.send(this.request());
      for (let env = await conv.recv(); env; env = await conv.recv()) {
        heard = true;
        if (this.#closed || this.#stream !== st) return;
        const f = failureOf(env);
        if (f) {
          this.#error = f;
          return;
        }
        this.apply(env, link);
        if (this.#error) return;
      }
    } catch (e) {
      // Refused for a place on the connection: it waits for one again.
      if (!heard && refusedOpen(e) && hold.refused()) refused = true;
      // A message breaking the protocol resets the stream; the link or the
      // stream ended otherwise. Either way it resumes later, unless the
      // subscription finds the end final.
      if (e instanceof InvalidExchange) st.reset(CODE_INVALID);
      const fatal = refused || this.#yielded ? undefined : this.interrupted(e);
      if (fatal) {
        this.#error = fatal;
        return;
      }
    } finally {
      st.reset(CODE_CANCEL);
      if (this.#stream === st) {
        this.#stream = undefined;
        const yielded = this.#yielded;
        this.#yielded = false;
        // One that gave its place up, or found none, waits for one in turn.
        if ((refused || yielded) && !this.#closed && !this.#error && this.#link === link)
          this.#queue(link);
        else this.#again(link);
      }
    }
  }

  // #again starts again on link if it is still current; a new link starts
  // every subscription anyway.
  #again(link: Link): void {
    if (this.#closed || this.#error || this.#link !== link) return;
    clearTimeout(this.#retry);
    this.#retry = setTimeout(() => {
      if (this.#remote.linkIs(link) && !this.#stream) this.start(link);
    }, RETRY_MS);
  }
}

const rowBytes = (r: { id: string; data: Uint8Array }) => utf8Len(r.id) + r.data.length;

function sameRow(a: Row, b: { version: bigint; data: Uint8Array }): boolean {
  return a.version === b.version && compareBytes(a.data, b.data) === 0;
}

// Mirror is a local copy of one owned collection, kept up to date while
// linked and kept as is while not; bounded by mirrorRows and mirrorBytes.
// One started from a copy is caught up as of that copy, and resumes from
// it.
export class Mirror extends Subscription {
  readonly collection: string;
  readonly #rows = new Map<string, Row>();
  #bytes = 0;
  readonly #onChange: ((c: RowChanges) => void) | undefined;
  #node: Uint8Array | undefined;
  #cursor: { epoch: Uint8Array; seq: bigint } | undefined;
  // #stale, during a reset, are the ids held when it began that no row
  // sent since has confirmed; the batch that ends the reset drops them.
  // It only ever shrinks from the rows held, so it is bounded by them.
  #stale: Set<string> | undefined;

  /** @internal How many ids a reset in progress holds, for tests. */
  static staleIds(m: Mirror): number {
    return m.#stale?.size ?? 0;
  }
  #synced = false;
  #live = false;

  constructor(
    remote: Remote,
    s: Settings,
    collection: string,
    onChange: ((c: RowChanges) => void) | undefined,
    copy: MirrorCopy | undefined,
  ) {
    super(remote, s);
    this.collection = collection;
    this.#onChange = onChange;
    this.#node = remote.key;
    if (copy) this.#import(copy);
  }

  // #import checks copy whole before holding any of its rows.
  #import(copy: MirrorCopy): void {
    const bad = (why: string) => new RangeError(`keywire: a mirror copy ${why}`);
    if (!(copy.node instanceof Uint8Array) || copy.node.length !== 32) throw bad("names its Node");
    if (this.#node && !sameBytes(copy.node, this.#node)) throw bad("of another Node");
    if (copy.collection !== this.collection) throw bad("of another collection");
    if (!(copy.epoch instanceof Uint8Array) || copy.epoch.length !== 16)
      throw bad("has a 16-byte epoch");
    if (typeof copy.seq !== "bigint" || copy.seq < 0n) throw bad("has a sequence number");
    if (!Array.isArray(copy.rows) || copy.rows.length > this.s.mirrorRows)
      throw bad(`holds at most ${this.s.mirrorRows} rows`);
    const ids = new Set<string>();
    let bytes = 0;
    for (const r of copy.rows) {
      if (
        !validName(r?.id, this.s.limits.maxName) ||
        !(r.data instanceof Uint8Array) ||
        r.data.length > this.s.limits.maxValue ||
        r.deleted !== false ||
        typeof r.version !== "bigint" ||
        ids.has(r.id)
      )
        throw bad("holds only valid rows, one per id");
      ids.add(r.id);
      bytes += rowBytes(r);
    }
    if (bytes > this.s.mirrorBytes) throw bad(`holds at most ${this.s.mirrorBytes} bytes`);
    for (const r of copy.rows) {
      // Copied: a small view keeps no large buffer of the caller's alive.
      this.#rows.set(r.id, {
        id: r.id,
        version: r.version,
        data: new Uint8Array(r.data),
        deleted: false,
      });
    }
    this.#bytes = bytes;
    this.#node = new Uint8Array(copy.node);
    this.#cursor = { epoch: new Uint8Array(copy.epoch), seq: copy.seq };
    this.#synced = true;
  }

  // live reports whether the Node has caught the mirror up since it
  // started, rather than its rows being only those of a copy.
  get live(): boolean {
    return this.#live && this.synced;
  }

  // synced reports whether the mirror has caught up with the Node at least
  // once and is not in the middle of a reset.
  get synced(): boolean {
    return this.#synced && !this.#stale;
  }

  get size(): number {
    return this.#rows.size;
  }

  get(id: string): Row | undefined {
    const r = this.#rows.get(id);
    return r && { ...r, data: new Uint8Array(r.data) };
  }

  rows(): IterableIterator<Row> {
    return [...this.#rows.values()]
      .map((r) => ({ ...r, data: new Uint8Array(r.data) }))
      [Symbol.iterator]();
  }

  // copy is the mirror as it stands, while caught up and outside a reset.
  copy(): MirrorCopy | undefined {
    if (!this.synced || !this.#cursor || !this.#node) return undefined;
    return {
      node: new Uint8Array(this.#node),
      collection: this.collection,
      epoch: new Uint8Array(this.#cursor.epoch),
      seq: this.#cursor.seq,
      rows: [...this.#rows.values()].map((r) => ({ ...r, data: new Uint8Array(r.data) })),
    };
  }

  protected override linkedTo(link: Link): void {
    // A guest's Remote learns its Node at the first link: a copy of
    // another Node's is dropped.
    if (this.#node && !sameBytes(this.#node, link.peer)) {
      const removed = [...this.#rows.keys()];
      this.#rows.clear();
      this.#bytes = 0;
      this.#cursor = undefined;
      this.#synced = false;
      if (removed.length > 0) this.#onChange?.({ upserted: [], removed });
    }
    this.#node = new Uint8Array(link.peer);
  }

  protected request(): Body {
    return {
      case: "subscribe",
      value: { collection: this.collection, ...(this.#cursor && { cursor: this.#cursor }) },
    };
  }

  protected apply(env: Envelope): void {
    if (env.body.case !== "rows") throw new InvalidExchange("not a row batch");
    const b: RowBatch = env.body.value;
    if (b.cursor?.epoch.length !== 16) throw new InvalidExchange("a batch's cursor");
    for (const r of b.rows)
      if (
        !validName(r.id, this.s.limits.maxName) ||
        r.data.length > this.s.limits.maxValue ||
        (r.deleted && r.data.length > 0)
      )
        throw new InvalidExchange("an invalid row");
    const stale = b.reset ? new Set(this.#rows.keys()) : this.#stale;
    // Worked out before any of it is held: the batch fits whole or fails
    // the mirror.
    const next = new Map<string, Row | null>();
    const confirmed = new Set<string>();
    let count = this.#rows.size;
    let bytes = this.#bytes;
    const held = (id: string) => (next.has(id) ? next.get(id) : this.#rows.get(id));
    for (const r of b.rows) {
      const wasStale = !!stale?.has(r.id) && !confirmed.has(r.id);
      if (wasStale) confirmed.add(r.id);
      const old = held(r.id) ?? undefined;
      if (r.deleted) {
        if (old) {
          next.set(r.id, null);
          count--;
          bytes -= rowBytes(old);
        }
      } else if (!old || r.version > old.version || (wasStale && !sameRow(old, r))) {
        // A reset makes what is held stale: its versions belong to the old
        // epoch, so a row sent before the next synced batch replaces it.
        next.set(r.id, { id: r.id, version: r.version, data: r.data, deleted: false });
        if (!old) count++;
        bytes += rowBytes(r) - (old ? rowBytes(old) : 0);
      }
    }
    if (count > this.s.mirrorRows || bytes > this.s.mirrorBytes) {
      this.fail(
        new StateFull(
          `a mirror holds at most ${this.s.mirrorRows} rows and ${this.s.mirrorBytes} bytes`,
        ),
      );
      return;
    }
    const changes: RowChanges = { upserted: [], removed: [] };
    const wasLive = this.live;
    for (const id of confirmed) stale!.delete(id);
    this.#stale = stale;
    for (const [id, r] of next) {
      if (r) {
        this.#rows.set(id, r);
        changes.upserted.push({ ...r, data: new Uint8Array(r.data) });
      } else {
        this.#rows.delete(id);
        changes.removed.push(id);
      }
    }
    this.#bytes = bytes;
    if (b.synced) {
      if (this.#stale) {
        for (const id of this.#stale) {
          const r = this.#rows.get(id);
          if (r) {
            this.#rows.delete(id);
            this.#bytes -= rowBytes(r);
            changes.removed.push(id);
          }
        }
        this.#stale = undefined;
      }
      this.#synced = true;
      this.#live = true;
    }
    this.#cursor = { epoch: b.cursor.epoch, seq: b.cursor.seq };
    // Catching up is told even when it changed nothing, so that "none" can
    // be told from "not yet known".
    if (
      this.#onChange &&
      (changes.upserted.length > 0 || changes.removed.length > 0 || this.live !== wasLive)
    )
      this.#onChange(changes);
  }
}

function logBatch(env: Envelope, s: Settings): LogBatch {
  if (env.body.case !== "log") throw new InvalidExchange("not a log batch");
  const m = env.body.value;
  if (m.epoch.length !== 16 || m.entries.some((e) => e.length > s.limits.maxValue))
    throw new InvalidExchange("a malformed log batch");
  return m;
}

// LogSubscription follows an append-only log, resuming after the last
// entry received.
export class LogSubscription extends Subscription {
  readonly log: string;
  readonly #handler: LogHandler;
  readonly #tail: bigint;
  #epoch: Uint8Array = new Uint8Array(0);
  #offset = 0n;

  constructor(remote: Remote, s: Settings, log: string, handler: LogHandler, opts: LogOptions) {
    super(remote, s);
    this.log = log;
    this.#handler = handler;
    const tail = opts.tail ?? 0;
    if (!Number.isSafeInteger(tail) || tail < 0) throw new RangeError("keywire: tail is 0 or more");
    this.#tail = BigInt(tail);
    if (opts.from) {
      if (opts.from.epoch.length !== 16 || opts.from.offset < 0n)
        throw new RangeError("keywire: a log resumes from a 16-byte epoch and an offset");
      this.#epoch = new Uint8Array(opts.from.epoch);
      this.#offset = opts.from.offset;
    }
  }

  // offset is where the next entry goes.
  get offset(): bigint {
    return this.#offset;
  }

  protected request(): Body {
    return {
      case: "subscribeLog",
      value: { log: this.log, epoch: this.#epoch, offset: this.#offset, tail: this.#tail },
    };
  }

  protected apply(env: Envelope): void {
    const b = logBatch(env, this.s);
    if (b.reset) {
      this.#epoch = b.epoch;
      this.#offset = b.offset;
      this.#handler.reset?.(b.offset, new Uint8Array(b.epoch));
    }
    if (b.offset !== this.#offset) throw new InvalidExchange("a log batch out of order");
    if (b.entries.length === 0 && !b.synced) return;
    this.#handler.entries(b.offset, b.entries, b.synced);
    this.#offset += BigInt(b.entries.length);
  }
}

// MAX_FEED_SEQ bounds a feed's sequence numbers: 2^63-1.
const MAX_FEED_SEQ = (1n << 63n) - 1n;
// MAX_FEED_TIME bounds a feed entry's timeMs on the wire: 2^53-1.
const MAX_FEED_TIME = BigInt(Number.MAX_SAFE_INTEGER);

// refusedAsMalformed reports whether the Node reset a feed stream as
// breaking the protocol (code 0), as one that knows no feeds does with a
// feed request: final, never resumed.
const refusedAsMalformed = (e: unknown): e is ResetError =>
  e instanceof ResetError && e.remote && e.code === CODE_INVALID;

const notServed = (e: ResetError) =>
  new InvalidExchange(
    `the Node refused the feed request as malformed (${e.message}): it may serve no feeds`,
  );

// feedCursor checks and copies a cursor the application gave.
function feedCursor(c: FeedCursor | undefined): FeedCursor | undefined {
  if (c === undefined) return undefined;
  if (
    !(c?.epoch instanceof Uint8Array) ||
    c.epoch.length !== 16 ||
    typeof c.seq !== "bigint" ||
    c.seq < 0n ||
    c.seq > MAX_FEED_SEQ
  )
    throw new RangeError("keywire: a feed cursor is a 16-byte epoch and a seq from 0 to 2^63-1");
  return { epoch: new Uint8Array(c.epoch), seq: c.seq };
}

const copyCursor = (c: FeedCursor): FeedCursor => ({ epoch: new Uint8Array(c.epoch), seq: c.seq });

// feedBatch checks a feed batch against the cursor it follows (none if
// cur is undefined), as Go's client does: a reset when there is none, or
// as the first answer to any; an epoch that changes only with a reset;
// entries ascending, past the cursor and what was missed, up to the
// batch's own cursor; and, but first, a batch carrying entries or news.
function feedBatch(
  env: Envelope,
  maxValue: number,
  cur: FeedCursor | undefined,
  first: boolean,
): FeedBatch {
  if (env.body.case !== "feed") throw new InvalidExchange("not a feed batch");
  const m = env.body.value;
  if (m.epoch.length !== 16) throw new InvalidExchange("a malformed feed batch");
  const order = () => new InvalidExchange("a feed batch out of order");
  let from = 0n;
  if (m.reset) {
    if (m.missed !== 0n) throw order();
  } else if (!cur || compareBytes(m.epoch, cur.epoch) !== 0) {
    throw order();
  } else {
    from = cur.seq + m.missed;
    if (m.next < from) throw order();
  }
  if (!first && !m.reset && m.entries.length === 0 && m.missed === 0n && !m.synced) throw order();
  if (m.next > MAX_FEED_SEQ) throw order();
  const entries: FeedEntry[] = [];
  let last = from;
  for (const e of m.entries) {
    if (
      e.seq <= last ||
      e.seq > m.next ||
      e.timeMs === 0n ||
      e.timeMs > MAX_FEED_TIME ||
      e.data.length > maxValue
    )
      throw order();
    entries.push({ seq: e.seq, timeMs: Number(e.timeMs), data: e.data });
    last = e.seq;
  }
  return {
    reset: m.reset,
    missed: m.missed,
    synced: m.synced,
    entries,
    cursor: { epoch: m.epoch, seq: m.next },
  };
}

// FeedSubscription follows a feed, resuming from its cursor.
export class FeedSubscription extends Subscription {
  readonly feed: string;
  readonly #handler: FeedHandler;
  #cursor: FeedCursor | undefined;
  // first: the next batch is the first on its stream.
  #first = true;
  #stalls = 0;

  constructor(
    remote: Remote,
    s: Settings,
    feed: string,
    handler: FeedHandler,
    from: FeedCursor | undefined,
  ) {
    super(remote, s);
    this.feed = feed;
    this.#handler = handler;
    this.#cursor = from;
  }

  // cursor is where the subscription is: the cursor it was opened with
  // until its first batch, then the last batch's; undefined before any.
  get cursor(): FeedCursor | undefined {
    return this.#cursor && copyCursor(this.#cursor);
  }

  // stalls counts the times the Node cut the subscription off for taking
  // no batch within its FeedStall; each time it resumed from its cursor.
  get stalls(): number {
    return this.#stalls;
  }

  protected override linkedTo(): void {
    this.#first = true;
  }

  protected request(): Body {
    return {
      case: "subscribeFeed",
      value: {
        feed: this.feed,
        epoch: this.#cursor?.epoch ?? new Uint8Array(0),
        after: this.#cursor?.seq ?? 0n,
      },
    };
  }

  protected apply(env: Envelope): void {
    const b = feedBatch(env, this.s.limits.maxValue, this.#cursor, this.#first);
    if (b.reset) this.#handler.reset?.(new Uint8Array(b.cursor.epoch));
    this.#handler.entries(b.entries, copyCursor(b.cursor), { missed: b.missed, synced: b.synced });
    this.#first = false;
    this.#cursor = b.cursor;
  }

  protected override interrupted(e: unknown): Error | undefined {
    if (refusedAsMalformed(e)) return notServed(e);
    if (!(e instanceof ResetError && e.remote && e.code === CODE_SLOW)) return undefined;
    this.#stalls++;
    try {
      this.#handler.stalled?.();
    } catch {
      // The handler's failure is its own.
    }
    return undefined;
  }
}

// readFeed reads one batch of feed after from: the Node answers exactly
// one, then ends the stream.
async function readFeed(
  link: Link,
  s: Settings,
  feed: string,
  from: FeedCursor | undefined,
  limit: number,
): Promise<FeedBatch> {
  const { conv, first } = await request(link, s, {
    case: "readFeed",
    value: {
      feed,
      epoch: from?.epoch ?? new Uint8Array(0),
      after: from?.seq ?? 0n,
      limit: BigInt(limit),
    },
  }).catch((e: unknown) => {
    throw refusedAsMalformed(e) ? notServed(e) : e;
  });
  try {
    const b = feedBatch(first, s.limits.maxValue, from, true);
    if (b.entries.length > limit) throw new InvalidExchange("a feed batch out of order");
    if ((await conv.recv()) !== null)
      throw new InvalidExchange("more than one batch for a feed read");
    return b;
  } finally {
    conv.stream.reset(CODE_CANCEL);
  }
}

// readLog collects a log read's pages, each ending where the later one
// began, until limit entries or the Node ends the stream.
async function readLog(
  link: Link,
  s: Settings,
  log: string,
  epoch: Uint8Array,
  before: bigint,
  limit: number,
): Promise<LogRange> {
  const { conv, first } = await request(link, s, {
    case: "readLog",
    value: { log, epoch, before, limit: BigInt(limit) },
  });
  try {
    const pages: Uint8Array[][] = [];
    let end = before;
    let total = 0;
    for (let env: Envelope | null = first; env; env = await conv.recv()) {
      const f = failureOf(env);
      if (f) throw f;
      const b = logBatch(env, s);
      const n = b.entries.length;
      if (
        b.reset ||
        b.synced ||
        compareBytes(b.epoch, epoch) !== 0 ||
        b.offset + BigInt(n) !== end ||
        (n === 0 && env !== first) ||
        total + n > limit
      )
        throw new InvalidExchange("a log page out of order");
      if (n === 0) break;
      pages.push(b.entries);
      end = b.offset;
      total += n;
      if (total === limit || end === 0n) break;
    }
    return { epoch, offset: end, entries: pages.reverse().flat() };
  } finally {
    conv.stream.reset(CODE_CANCEL);
  }
}

// HASH_PAGE is the most hashes one BlobHashes message carries.
const HASH_PAGE = 1024;

const sha256 = async (b: Uint8Array): Promise<Uint8Array> =>
  new Uint8Array(await crypto.subtle.digest("SHA-256", b as Uint8Array<ArrayBuffer>));

// chunksOf is how many chunks a blob of size bytes has. Sizes are bounded
// by maxBlob (at most 2^40) before they reach it; anything but a safe
// integer is refused rather than rounded.
function chunksOf(size: number, chunk: number): number {
  if (!Number.isSafeInteger(size) || size < 0)
    throw new RangeError(`keywire: a blob size of ${size} bytes`);
  return Math.floor(size / chunk) + (size % chunk === 0 ? 0 : 1);
}

// boundary reports whether at is a chunk boundary of a blob of size bytes.
const boundary = (at: number, size: number, chunk: number) =>
  at <= size && (at % chunk === 0 || at === size);

// sent sends body on conv; if that fails, the Node may have refused the
// blob and closed: its Failure, if it sent one, is the error.
async function sent(conv: Conv, body: Body): Promise<void> {
  try {
    await conv.send(body);
  } catch (e) {
    let env: Envelope | null = null;
    try {
      env = await conv.recv();
    } catch {
      // No answer: the send's failure stands.
    }
    const f = env && failureOf(env);
    throw f ?? e;
  }
}

// BlobReader is one readBlob call: its attempts, each resuming where the
// last chunk handed on ended, and the verified stream they fill.
class BlobReader {
  readonly head: Promise<BlobRead>;
  readonly stream: ReadableStream<Uint8Array>;
  #resolve!: (r: BlobRead) => void;
  #reject!: (e: unknown) => void;
  #controller!: ReadableStreamDefaultController<Uint8Array>;
  #headed = false;
  // ended: the consumer cancelled the stream, or the Remote closed; no
  // attempt goes on.
  #ended = false;
  #wake: (() => void) | undefined;
  #st: Stream | undefined;
  #size: number | undefined;
  // next is where the chunks handed on end.
  #next: number;

  constructor(
    readonly s: Settings,
    readonly name: string,
    readonly variant: Uint8Array,
    readonly from: number,
    public digest: Uint8Array | undefined,
    readonly maxSize: number,
  ) {
    this.#next = from;
    this.head = new Promise((resolve, reject) => {
      this.#resolve = resolve;
      this.#reject = reject;
    });
    // Pulled: the next chunk is read from the Node only once the queue
    // is empty, so a read holds at most the chunk queued and the one
    // being received.
    this.stream = new ReadableStream<Uint8Array>(
      {
        start: (c) => {
          this.#controller = c;
        },
        pull: () => {
          this.#wake?.();
        },
        cancel: () => {
          this.#end();
        },
      },
      { highWaterMark: 1 },
    );
  }

  #end(): void {
    this.#ended = true;
    this.#st?.reset(CODE_CANCEL);
    this.#wake?.();
  }

  // stop ends the read with e as its Remote closes: a wait for demand is
  // woken, the stream reset, the head or the stream failed with e, and no
  // attempt follows.
  stop(e: Error): void {
    if (this.#ended) return;
    this.fail(e);
    this.#end();
  }

  #demand(): Promise<void> {
    if (this.#ended || (this.#controller.desiredSize ?? 0) > 0) return Promise.resolve();
    return new Promise((resolve) => {
      this.#wake = () => {
        this.#wake = undefined;
        resolve();
      };
    });
  }

  // fail ends the call with e: the head's promise if it is still to come,
  // else the stream.
  fail(e: unknown): void {
    if (this.#ended) return;
    if (!this.#headed) this.#reject(e);
    else this.#controller.error(e);
  }

  async attempt(link: Link): Promise<void> {
    if (this.#ended) return;
    try {
      await this.#attempt(link);
    } catch (e) {
      if (this.#ended) return;
      throw e;
    }
  }

  async #attempt(link: Link): Promise<void> {
    const s = this.s;
    const chunk = s.limits.chunkSize;
    const { conv, first } = await request(
      link,
      s,
      {
        case: "readBlob",
        value: {
          name: this.name,
          variant: this.variant,
          from: BigInt(this.#next),
          chunkSize: BigInt(chunk),
          // Whenever the digest is known it is sent, from 0 too: an
          // attempt after the head must not take another blob under it.
          digest: this.digest ?? new Uint8Array(0),
        },
      },
      (st) => {
        this.#st = st;
      },
    );
    try {
      if (first.body.case !== "blobHead") throw new InvalidExchange("not a blob head");
      const head = first.body.value;
      if (head.digest.length !== 32) throw new InvalidExchange("a blob digest not of 32 bytes");
      if (head.size > BigInt(this.maxSize))
        throw new Failure("too_large", `blob ${this.name} is larger than this read takes`);
      const size = Number(head.size);
      if (
        (this.digest && !sameBytes(head.digest, this.digest)) ||
        !boundary(this.#next, size, chunk)
      )
        throw new InvalidExchange("a blob head not of the blob resumed");
      this.digest = new Uint8Array(head.digest);
      this.#size = size;
      const n = chunksOf(size, chunk);
      const hashes = new Uint8Array(32 * n);
      const short = () => new Failure("short", `blob ${this.name} ended before its last chunk`);
      const next = async (): Promise<Envelope> => {
        const env = await conv.recv();
        if (env === null) throw short();
        const f = failureOf(env);
        if (f) throw f;
        return env;
      };
      for (let got = 0; got < n; ) {
        const env = await next();
        if (env.body.case !== "blobHashes") throw new InvalidExchange("not a hash page");
        const page = env.body.value.hashes;
        const k = page.length / 32;
        if (page.length === 0 || page.length % 32 !== 0 || k > HASH_PAGE || k > n - got)
          throw new InvalidExchange("a hash page out of bounds");
        hashes.set(page, 32 * got);
        got += k;
      }
      if (!sameBytes(await sha256(hashes), this.digest))
        throw new Failure("digest", "the hash list is not the blob's digest");
      if (!this.#headed) {
        this.#headed = true;
        this.#resolve({
          size,
          digest: new Uint8Array(this.digest),
          from: this.from,
          stream: this.stream,
        });
      }
      for (let i = chunksOf(this.#next, chunk); i < n; i++) {
        await this.#demand();
        if (this.#ended) return;
        const want = Math.min(chunk, size - i * chunk);
        const out = new Uint8Array(want);
        for (let at = 0; at < want; ) {
          const env = await next();
          if (env.body.case !== "blob") throw new InvalidExchange("not a blob page");
          const data = env.body.value.data;
          if (data.length === 0 || at + data.length > want)
            throw new InvalidExchange("a blob page across a chunk");
          out.set(data, at);
          at += data.length;
        }
        if (!sameBytes(await sha256(out), hashes.subarray(32 * i, 32 * i + 32))) {
          conv.stream.reset(CODE_INVALID);
          throw new Failure("corrupt", `chunk ${i} of blob ${this.name} is not its hash`);
        }
        if (this.#ended) return;
        this.#controller.enqueue(out);
        this.#next += want;
      }
      const end = await conv.recv();
      if (end !== null) throw failureOf(end) ?? new InvalidExchange("a message after the blob");
      if (this.#ended) return;
      this.#controller.close();
    } finally {
      conv.stream.reset(CODE_CANCEL);
    }
  }
}

// chunkSource reads a blob write's source chunk by chunk, from offset on.
interface ChunkSource {
  next(want: number): Promise<Uint8Array>;
  close(): void;
}

function chunkSource(
  source: Blob | BlobStreamSource,
  offset: number,
  chunkSize: number,
): ChunkSource {
  const changed = (why: string) => new Failure("changed", `the blob's source ${why}`);
  if (isBlob(source)) {
    let at = offset;
    return {
      async next(want) {
        let b: Uint8Array;
        try {
          b = new Uint8Array(await source.slice(at, at + want).arrayBuffer());
        } catch (e) {
          throw changed(`could not be read: ${e}`);
        }
        if (b.length !== want) throw changed("ended early");
        at += want;
        return b;
      },
      close() {},
    };
  }
  let reader: ReadableStreamDefaultReader<Uint8Array>;
  try {
    reader = source.open(offset).getReader();
  } catch (e) {
    throw changed(`could not be opened: ${e}`);
  }
  let rest: Uint8Array = new Uint8Array(0);
  return {
    async next(want) {
      const out = new Uint8Array(want);
      for (let at = 0; at < want; ) {
        if (rest.length === 0) {
          let r: ReadableStreamReadResult<Uint8Array>;
          try {
            r = await reader.read();
          } catch (e) {
            throw changed(`could not be read: ${e}`);
          }
          if (r.done) throw changed("ended early");
          if (!(r.value instanceof Uint8Array)) throw changed("gave something other than bytes");
          // A piece is at most one chunk, and is copied: what is held of it
          // beside the chunk being filled is bounded, whatever buffer the
          // source's view is of.
          if (r.value.length > chunkSize)
            throw new RangeError(
              `keywire: a blob source gave a piece of ${r.value.length} bytes, past chunkSize (${chunkSize})`,
            );
          rest = new Uint8Array(r.value);
        }
        const n = Math.min(want - at, rest.length);
        out.set(rest.subarray(0, n), at);
        rest = n === rest.length ? new Uint8Array(0) : rest.subarray(n);
        at += n;
      }
      return out;
    },
    close() {
      rest = new Uint8Array(0);
      void reader.cancel().catch(() => {});
    },
  };
}

const isBlob = (x: unknown): x is Blob => typeof Blob !== "undefined" && x instanceof Blob;

// BlobWriter is one writeBlob call: its source hashed once, then its
// attempts, each sending what the sink does not hold.
class BlobWriter {
  #hashes: Uint8Array | undefined;
  #digest: Uint8Array | undefined;
  #stopped: Error | undefined;
  #src: ChunkSource | undefined;
  #st: Stream | undefined;

  constructor(
    readonly s: Settings,
    readonly prefix: string,
    readonly source: Blob | BlobStreamSource,
    readonly size: number,
  ) {}

  // stop ends the write with e as its Remote closes: its source reader is
  // cancelled, its stream reset, and no attempt starts or goes on.
  stop(e: Error): void {
    if (this.#stopped) return;
    this.#stopped = e;
    this.#src?.close();
    this.#st?.reset(CODE_CANCEL);
  }

  #open(offset: number): ChunkSource {
    if (this.#stopped) throw this.#stopped;
    this.#src = chunkSource(this.source, offset, this.s.limits.chunkSize);
    return this.#src;
  }

  // #step awaits p, and fails with why the write stopped if it did meanwhile.
  async #step<T>(p: Promise<T>): Promise<T> {
    try {
      const v = await p;
      if (this.#stopped) throw this.#stopped;
      return v;
    } catch (e) {
      throw this.#stopped ?? e;
    }
  }

  async #hash(): Promise<void> {
    const chunk = this.s.limits.chunkSize;
    const n = chunksOf(this.size, chunk);
    const hashes = new Uint8Array(32 * n);
    const src = this.#open(0);
    try {
      for (let i = 0; i < n; i++)
        hashes.set(
          await this.#step(
            sha256(await this.#step(src.next(Math.min(chunk, this.size - i * chunk)))),
          ),
          32 * i,
        );
    } finally {
      src.close();
    }
    this.#hashes = hashes;
    this.#digest = await sha256(hashes);
  }

  async attempt(link: Link): Promise<string> {
    if (this.#stopped) throw this.#stopped;
    if (!this.#hashes) await this.#hash();
    if (this.#stopped) throw this.#stopped;
    const hashes = this.#hashes!;
    const s = this.s;
    const chunk = s.limits.chunkSize;
    const n = chunksOf(this.size, chunk);
    const { conv, first } = await this.#step(
      request(
        link,
        s,
        {
          case: "writeBlob",
          value: {
            prefix: this.prefix,
            size: BigInt(this.size),
            chunkSize: BigInt(chunk),
            digest: this.#digest!,
          },
        },
        (st) => {
          this.#st = st;
        },
      ),
    );
    let src: ChunkSource | undefined;
    try {
      if (first.body.case !== "blobReady") throw new InvalidExchange("not ready for a blob");
      const held = first.body.value.held;
      if (held > BigInt(this.size) || !boundary(Number(held), this.size, chunk))
        throw new InvalidExchange("a sink holding bytes off a chunk boundary");
      for (let i = 0; i < n; i += HASH_PAGE)
        await sent(conv, {
          case: "blobHashes",
          value: { hashes: hashes.subarray(32 * i, 32 * Math.min(n, i + HASH_PAGE)) },
        });
      const start = chunksOf(Number(held), chunk);
      if (start < n) src = this.#open(start * chunk);
      for (let i = start; i < n; i++) {
        const data = await this.#step(src!.next(Math.min(chunk, this.size - i * chunk)));
        if (!sameBytes(await sha256(data), hashes.subarray(32 * i, 32 * i + 32)))
          throw new Failure("changed", `chunk ${i} of the blob changed since it was hashed`);
        for (let at = 0; at < data.length; at += s.limits.pageBytes)
          await sent(conv, {
            case: "blob",
            value: { data: data.subarray(at, at + s.limits.pageBytes) },
          });
      }
      await conv.stream.closeWrite();
      const env = await conv.recv();
      if (env === null) throw new InvalidExchange("no answer to a blob");
      const f = failureOf(env);
      if (f) throw f;
      if (env.body.case !== "blobWritten") throw new InvalidExchange("not an answer to a blob");
      return env.body.value.name;
    } finally {
      src?.close();
      conv.stream.reset(CODE_CANCEL);
    }
  }
}

async function openChannel(
  link: Link,
  s: Settings,
  name: string,
  payload: Uint8Array,
  opened?: (st: Stream) => void,
  signal?: AbortSignal,
): Promise<Channel> {
  const { conv, first } = await request(
    link,
    s,
    { case: "openChannel", value: { name, payload } },
    opened,
    signal,
  );
  if (first.body.case !== "channelOpened") {
    conv.stream.reset(CODE_CANCEL);
    throw new InvalidExchange(`channel ${name} not opened`);
  }
  return {
    send: async (data) => {
      if (data.length > s.limits.maxChannelMessage)
        throw new RangeError(
          `keywire: a channel message is at most ${s.limits.maxChannelMessage} bytes`,
        );
      await conv.send({ case: "channelMessage", value: { data } });
    },
    recv: async () => {
      const env = await conv.recv();
      if (env === null) return null;
      const f = failureOf(env);
      if (f) throw f;
      if (
        env.body.case !== "channelMessage" ||
        env.body.value.data.length > s.limits.maxChannelMessage
      ) {
        conv.stream.reset(CODE_INVALID);
        throw new InvalidExchange(`not a message of channel ${name}`);
      }
      return env.body.value.data;
    },
    close: () => conv.stream.closeWrite(),
    abandon: () => conv.stream.reset(CODE_CANCEL),
  };
}

// busyRetries are how long to wait before asking again a Node that answers
// "busy": what a Queue asks is safe to ask again.
const busyRetries = [100, 400, 1_600];
// lostRetries is how many times a request is asked again on the next link
// after the one it was asked on was lost.
const lostRetries = 2;

// Queue asks a Node at most limit requests at a time, keeping at most
// maxWaiting more until one is answered.
class Queue {
  readonly #waiting: (() => void)[] = [];
  #asking = 0;

  constructor(
    readonly limit: number,
    readonly maxWaiting: number,
    readonly remote: Remote,
  ) {}

  // signal aborting gives up a request waiting for its turn, leaving the
  // queue at once, or for a link, and ends one asked with its reason.
  async ask<T>(send: (link: Link) => Promise<T>, signal?: AbortSignal): Promise<T> {
    if (this.#asking >= this.limit) {
      if (this.#waiting.length >= this.maxWaiting)
        throw new Failure("busy", "too many requests are waiting to be asked");
      await new Promise<void>((resolve, reject) => {
        const turn = () => {
          signal?.removeEventListener("abort", aborted);
          resolve();
        };
        const aborted = () => {
          const i = this.#waiting.indexOf(turn);
          if (i < 0) return;
          this.#waiting.splice(i, 1);
          reject(signal?.reason);
        };
        this.#waiting.push(turn);
        signal?.addEventListener("abort", aborted, { once: true });
      });
    } else {
      this.#asking++;
    }
    try {
      let busy = 0;
      let lost = 0;
      for (;;) {
        if (signal?.aborted) throw signal.reason;
        if (this.remote.closed) throw new Stopped("the Remote is closed");
        const c = await this.remote.nextLink(signal);
        if (signal?.aborted) throw signal.reason;
        if (!c)
          throw (
            this.remote.versionFailure() ?? new Failure("unreachable", "not connected to the Node")
          );
        try {
          return await send(c.link);
        } catch (e) {
          if (signal?.aborted) throw signal.reason;
          if (e instanceof Failure) {
            const delay = busyRetries[busy++];
            if (e.code !== "busy" || delay === undefined) throw e;
            await sleep(delay);
            continue;
          }
          // A broken exchange, a caller's mistake (as a blob source's
          // piece past chunkSize) or a closed Remote is not a lost link.
          if (
            e instanceof InvalidExchange ||
            e instanceof RangeError ||
            e instanceof TypeError ||
            e instanceof Stopped ||
            lost >= lostRetries
          )
            throw e;
          lost++;
          // The link failed under it: asked again on the next.
          if (this.remote.linkIs(c.link)) await sleep(RETRY_MS);
        }
      }
    } finally {
      // The slot passes to the next waiting, or is given up.
      const next = this.#waiting.shift();
      if (next) next();
      else this.#asking--;
    }
  }
}

interface Pending {
  id: Uint8Array;
  name: string;
  payload: Uint8Array;
  sinceMs: number;
  // priorMs is its age before this process took it; startMono when it did.
  priorMs: number;
  startMono: number;
  epoch: Uint8Array | undefined;
  // sent says it may have reached the Node: it was sent, or kept with an
  // epoch from an earlier run. One with an epoch not sent yet, waiting for
  // the watchers, is withdrawn rather than uncertain.
  sent: boolean;
  // keptAt is the change that gave it its epoch, which every watcher must
  // have seen before it is first sent; held says it waits for that.
  keptAt: number;
  held: boolean;
  link: Link | undefined;
  // stream is the one it is being sent or answered on, reset if it
  // settles otherwise (an abort, its age, the Remote closing).
  stream: Stream | undefined;
  timer: ReturnType<typeof setTimeout> | undefined;
  retry: ReturnType<typeof setTimeout> | undefined;
  // waiting stops its send waiting for a place on the link, as it settles
  // or is sent again.
  waiting: AbortController | undefined;
  resolve(o: CommandOutcome): void;
  reject(e: Error): void;
  unabort: (() => void) | undefined;
}

const MAX_TIMER = 0x7fffffff;

// newCommandId is a fresh id for a command.
export const newCommandId = () => crypto.getRandomValues(new Uint8Array(16));

// Outbox holds a Remote's commands until the Node answers them, sending
// each under its id on every new link; the Node runs an id once within its
// OutcomeAge. A sent command it can no longer vouch for becomes Uncertain.
// PendingWatcher is told of a Remote's outbox (Remote.watchPending).
export type PendingWatcher = (pending: PendingCommand[]) => void | Promise<void>;

// Watcher is one watchPending call in effect: done is the last change it
// has settled a call for, dirty says one came since its call began.
interface Watcher {
  f: PendingWatcher;
  done: number;
  dirty: boolean;
  running: boolean;
  gone: boolean;
}

// MAX_PENDING_WATCHERS bounds the watchPending calls in effect on one
// Remote.
const MAX_PENDING_WATCHERS = 16;

// EMPTY is what a settled command holds in place of its payload.
const EMPTY = new Uint8Array(0);

export class Outbox {
  readonly #pending: Pending[] = [];
  readonly #watchers = new Set<Watcher>();
  // version counts the changes told to the watchers.
  #version = 0;
  // watching counts the watchers in effect and those unwatched whose call
  // still runs, at most MAX_PENDING_WATCHERS.
  #watching = 0;
  #bytes = 0;
  #link: Link | undefined;
  #info: NodeInfo | undefined;

  constructor(
    readonly s: Settings,
    readonly current: () => { link: Link; info: NodeInfo } | undefined,
  ) {}

  get size(): number {
    return this.#pending.length;
  }

  submit(
    name: string,
    payload: Uint8Array,
    signal: AbortSignal | undefined,
    kept: PendingCommand | undefined,
  ): Promise<CommandOutcome> {
    const l = this.s.limits;
    if (!validName(name, l.maxName))
      return Promise.reject(
        new RangeError("keywire: a command name is a name (spec/state.md, 2.1)"),
      );
    if (!(payload instanceof Uint8Array) || payload.length > l.maxPayload)
      return Promise.reject(
        new RangeError(`keywire: a command payload is at most ${l.maxPayload} bytes`),
      );
    if (kept) {
      if (
        !(kept.id instanceof Uint8Array) ||
        kept.id.length !== 16 ||
        !Number.isSafeInteger(kept.sinceMs) ||
        kept.sinceMs < 0 ||
        (kept.epoch !== undefined &&
          (!(kept.epoch instanceof Uint8Array) || kept.epoch.length !== 16))
      )
        return Promise.reject(new RangeError("keywire: not a pending command"));
      if (this.#pending.some((p) => sameBytes(p.id, kept.id)))
        return Promise.reject(new RangeError("keywire: that command is pending already"));
    }
    if (signal?.aborted) return Promise.reject(signal.reason);
    if (
      this.#pending.length >= this.s.maxPendingCommands ||
      this.#bytes + payload.length > this.s.maxPendingBytes
    )
      return Promise.reject(new TooManyPending());
    return new Promise((resolve, reject) => {
      const now = Date.now();
      const p: Pending = {
        id: kept ? new Uint8Array(kept.id) : newCommandId(),
        name,
        // Copied: a small view keeps no large buffer of the caller's alive.
        payload: copyOf(payload),
        sinceMs: kept ? kept.sinceMs : now,
        priorMs: kept ? Math.max(0, now - kept.sinceMs) : 0,
        startMono: performance.now(),
        epoch: kept?.epoch && new Uint8Array(kept.epoch),
        sent: kept?.epoch !== undefined,
        keptAt: 0,
        held: false,
        link: undefined,
        stream: undefined,
        timer: undefined,
        retry: undefined,
        waiting: undefined,
        resolve,
        reject,
        unabort: undefined,
      };
      this.#pending.push(p);
      this.#bytes += p.payload.length;
      if (signal) {
        // Either way the outbox holds the command no more, and never sends
        // it again: its copy is zeroed and dropped as it settles. One sent
        // may still run; the caller settles it from its own copy
        // (pendingCommands).
        const abort = () => {
          if (p.sent) this.#uncertain(p, "aborted after it was sent");
          else this.#settle(p, () => p.reject(signal.reason));
        };
        signal.addEventListener("abort", abort, { once: true });
        p.unabort = () => signal.removeEventListener("abort", abort);
      }
      // Told first, as every change is: a command resumed with its epoch
      // goes at once, already kept.
      this.#notify();
      const c = this.current();
      if (c) this.#launch(c.link, c.info, [p]);
    });
  }

  // watch calls f with copies of the pending commands now and after each
  // change: one submitted, one given the outcome epoch it is first sent
  // under, one settled or withdrawn. Calls to one f are one at a time, in
  // order: while one runs, the changes after it are told in one call,
  // with the commands as they are then. A command is first sent under an
  // epoch only once every f has settled a call that saw it with that
  // epoch, however it settled: a durable copy of it can exist before the
  // Node could run it.
  watch(f: PendingWatcher): () => void {
    if (typeof f !== "function") throw new TypeError("keywire: f is a function");
    // A watcher unwatched while its call runs still counts until it ends.
    if (this.#watching >= MAX_PENDING_WATCHERS)
      throw new RangeError("keywire: too many watchers of an outbox");
    const w: Watcher = { f, done: 0, dirty: true, running: false, gone: false };
    this.#watchers.add(w);
    this.#watching++;
    void this.#deliver(w);
    return () => {
      if (w.gone) return;
      w.gone = true;
      this.#watchers.delete(w);
      if (!w.running) this.#watching--;
      this.#flush();
    };
  }

  // #deliver tells w of the outbox until it has seen the last change; what
  // f throws or rejects with is dropped.
  async #deliver(w: Watcher): Promise<void> {
    if (w.running) return;
    w.running = true;
    while (w.dirty && !w.gone) {
      w.dirty = false;
      const version = this.#version;
      try {
        await w.f(this.pending());
      } catch {
        // A watcher's failure is its own.
      }
      w.done = version;
      this.#flush();
    }
    w.running = false;
    if (w.gone) this.#watching--;
  }

  // #notify counts a change and has every watcher told of it; it returns
  // the change's number.
  #notify(): number {
    const version = ++this.#version;
    for (const w of this.#watchers) {
      w.dirty = true;
      void this.#deliver(w);
    }
    return version;
  }

  // #kept says every watcher has seen p with its epoch.
  #kept(p: Pending): boolean {
    for (const w of this.#watchers) if (w.done < p.keptAt) return false;
    return true;
  }

  // #flush sends the commands held for their watchers that every watcher
  // has now seen, on the current link, checked against it again.
  #flush(): void {
    const c = this.current();
    if (!c) return;
    const ready = this.#pending.filter((p) => p.held && this.#kept(p));
    for (const p of ready) p.held = false;
    if (ready.length) this.#launch(c.link, c.info, ready);
  }

  // start sends every pending command on link, a new link to the Node.
  start(link: Link, info: NodeInfo): void {
    this.#link = link;
    this.#info = info;
    this.#launch(
      link,
      info,
      this.#pending.filter((p) => p.link !== link),
    );
  }

  // #launch sends ps on link. One given the Node's outcome epoch now is
  // held until every watcher has seen it with it, as is one still held:
  // whatever launches it, it goes only once they have.
  #launch(link: Link, info: NodeInfo, ps: Pending[]): void {
    const fresh: Pending[] = [];
    const go: Pending[] = [];
    for (const p of ps) {
      const r = this.#stamp(info, p);
      if (r === "gone") continue;
      if (r === "fresh") fresh.push(p);
      // One still held goes now if every watcher has seen it: the #flush
      // that would have sent it may have found no link.
      else if (!this.#kept(p)) p.held = true;
      else {
        p.held = false;
        go.push(p);
      }
    }
    if (fresh.length) {
      // Held before any watcher is told: one launching again from within
      // its call finds them held.
      for (const p of fresh) {
        p.keptAt = this.#version + 1;
        p.held = true;
      }
      this.#notify();
      for (const p of fresh) {
        if (!p.held || !this.#pending.includes(p) || !this.#kept(p)) continue;
        p.held = false;
        go.push(p);
      }
    }
    for (const p of go) this.#go(link, info, p);
  }

  #age(p: Pending): number {
    return p.priorMs + (performance.now() - p.startMono);
  }

  #window(info: NodeInfo): number {
    return info.outcomeAgeMs - Math.max(info.outcomeAgeMs / 100, 60_000);
  }

  // #stamp checks p against the Node's outcome epoch and window: "gone"
  // if that settled it, "fresh" if it now has the epoch it is first sent
  // under, "ok" if it had one. One never sent takes the Node's epoch
  // anew if it changed: no Node has seen it.
  #stamp(info: NodeInfo, p: Pending): "gone" | "fresh" | "ok" {
    if (p.epoch && !p.sent && !sameBytes(p.epoch, info.outcomeEpoch)) p.epoch = undefined;
    if (p.epoch && !sameBytes(p.epoch, info.outcomeEpoch)) {
      this.#uncertain(p, "the Node's outcome epoch changed");
      return "gone";
    }
    if (p.epoch && this.#age(p) >= this.#window(info)) {
      this.#uncertain(p, "it is older than the Node keeps outcomes");
      return "gone";
    }
    if (p.epoch) return "ok";
    // The first send opens the Node's window for it: age counts from
    // here, however long it waited unsent.
    p.epoch = new Uint8Array(info.outcomeEpoch);
    p.sinceMs = Date.now();
    p.priorMs = 0;
    p.startMono = performance.now();
    return "fresh";
  }

  #go(link: Link, info: NodeInfo, p: Pending): void {
    this.#arm(p, info);
    // Arming may have settled it.
    if (!this.#pending.includes(p)) return;
    void this.#send(link, p);
  }

  // #arm makes p uncertain once its age passes the window the Node vouches
  // for.
  #arm(p: Pending, info: NodeInfo): void {
    if (p.timer !== undefined) return;
    const window = this.#window(info);
    const tick = () => {
      const left = window - this.#age(p);
      if (left <= 0) {
        p.timer = undefined;
        this.#uncertain(p, "it is older than the Node keeps outcomes");
        return;
      }
      p.timer = setTimeout(tick, Math.min(left, MAX_TIMER));
    };
    tick();
  }

  async #send(link: Link, p: Pending): Promise<void> {
    p.stream?.reset(CODE_CANCEL);
    p.stream = undefined;
    p.waiting?.abort();
    const waiting = new AbortController();
    p.waiting = waiting;
    clearTimeout(p.retry);
    // A link can be adopted again; its stream distinguishes each attempt.
    let stream: Stream | undefined;
    p.link = link;
    p.sent = true;
    try {
      const env = await once(
        link,
        this.s,
        { case: "command", value: { id: p.id, name: p.name, payload: p.payload } },
        (st) => {
          p.stream = stream = st;
        },
        waiting.signal,
      );
      if (p.stream !== stream || p.link !== link || !this.#pending.includes(p)) return;
      if (env.body.case !== "commandResult") throw new InvalidExchange("not a command result");
      const o = env.body.value.outcome;
      if (o.case === "accepted") {
        const result = commandResult(o.value.result, this.s.limits.maxCommandResult);
        this.#settle(p, () => p.resolve({ accepted: true, result }));
      } else if (o.case === "rejected") {
        const r = rejection(o.value.code, o.value.message);
        this.#settle(p, () => p.resolve({ accepted: false, ...r }));
      } else throw new InvalidExchange("a command result with no outcome");
      return;
    } catch (e) {
      // Stopped waiting for a place: sent again, or settled.
      if (waiting.signal.aborted && !stream) return;
      if (p.stream !== stream || p.link !== link || !this.#pending.includes(p)) return;
      // An answer that breaks the protocol may follow a run: the outcome
      // is unknown, and sending again would meet the same answer.
      if (e instanceof InvalidExchange) {
        this.#uncertain(p, `the Node's answer broke the protocol: ${e.message}`);
        return;
      }
      // The Node cannot tell whether it committed.
      if (e instanceof Failure && e.code === "indeterminate") {
        this.#uncertain(p, "the Node cannot tell whether it committed");
        return;
      }
      // A Failure is the Node's answer, but busy (not run, sent again):
      // internal recorded nothing, so the caller may submit it again.
      if (e instanceof Failure && e.code !== "busy") {
        this.#settle(p, () => p.reject(e));
        return;
      }
      // Unanswered, or not run: sent again.
    }
    if (p.link !== link) return;
    p.link = undefined;
    clearTimeout(p.retry);
    p.retry = setTimeout(() => {
      const c = this.current();
      if (this.#pending.includes(p) && !p.link && c?.link === link) this.#launch(link, c.info, [p]);
    }, RETRY_MS);
  }

  #uncertain(p: Pending, why: string): void {
    this.#settle(p, () => p.reject(new Uncertain(new Uint8Array(p.id), why)));
  }

  // #settle ends p: it is sent no more, and its copy of the payload is
  // zeroed and dropped. A send under way encoded its frame as it began.
  #settle(p: Pending, fn: () => void): void {
    const i = this.#pending.indexOf(p);
    if (i < 0) return;
    this.#pending.splice(i, 1);
    this.#bytes -= p.payload.length;
    p.payload.fill(0);
    p.payload = EMPTY;
    p.waiting?.abort();
    p.waiting = undefined;
    p.stream?.reset(CODE_CANCEL);
    p.stream = undefined;
    clearTimeout(p.timer);
    clearTimeout(p.retry);
    p.unabort?.();
    fn();
    this.#notify();
  }

  // pending are copies of every pending command.
  pending(): PendingCommand[] {
    return this.#pending.map((p) => ({
      id: new Uint8Array(p.id),
      name: p.name,
      payload: new Uint8Array(p.payload),
      sinceMs: p.sinceMs,
      ...(p.epoch && { epoch: new Uint8Array(p.epoch) }),
    }));
  }

  withdraw(id: Uint8Array): void {
    for (const p of [...this.#pending])
      if (sameBytes(p.id, id))
        this.#settle(p, () => p.reject(new Error("keywire: the command was withdrawn")));
  }

  // close withdraws every command never sent and makes the rest uncertain.
  close(): void {
    for (const p of [...this.#pending]) {
      if (p.sent) this.#uncertain(p, "its Remote closed");
      else this.#settle(p, () => p.reject(new Stopped("the Remote closed before it was sent")));
    }
  }
}
