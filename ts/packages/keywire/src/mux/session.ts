import type { Bytes } from "../noise/crypto.ts";
import type { CodecBudget, Compression } from "./codec.ts";
import { GoingAway, ProtocolError, ResetError, SessionClosed, SessionDrained } from "./errors.ts";
import {
  CODE_REFUSED,
  CONN_WINDOW,
  DATA_HEADER,
  FrameType,
  grantBatch,
  MAX_CONN_WINDOW,
  MAX_CONTROL,
  MAX_RECORD,
  MAX_STREAM_WINDOW,
  MalformedFrame,
  parseFrame,
  QUANTUM,
  RecordWriter,
  STREAM_WINDOW,
  widen,
} from "./frame.ts";
import { nextTask } from "./nexttask.ts";
import { Signal } from "./signal.ts";
import { Stream } from "./stream.ts";

// Records is the encrypted record channel below. write must consume record
// synchronously (the buffer is reused) and keep call order.
export interface Records {
  write(record: Bytes): void;
  close(): void;
}

export interface SessionConfig {
  // dialer selects odd stream ids; the other side uses even ones.
  dialer: boolean;
  // maxStreams bounds open streams, ours and the peer's together.
  maxStreams: number;
  // acceptBacklog bounds peer-opened streams not yet accepted.
  acceptBacklog: number;
  // keepAliveMs is the ping interval; the session closes after timeoutMs
  // without any record from the peer, or, while it carries a stream marked
  // with keep, after keptTimeoutMs (timeoutMs if shorter or absent). 0
  // sends no pings and sets no timer: the peer pings, and the owner checks
  // silence() against idleBound().
  keepAliveMs: number;
  timeoutMs: number;
  keptTimeoutMs?: number;
  // onOverdue, if set, is called each time the session becomes overdue
  // (see overdue()), as a keepalive finds it so.
  onOverdue?: () => void;
  // stallTimeoutMs closes the session when a writer waits this long for
  // connection credit: the peer is alive but not reading.
  stallTimeoutMs: number;
  // A positive timeout enables first-byte service routing.
  serviceTimeoutMs?: number;
  // refuseApplication resets streams for service 0 instead of accepting them.
  refuseApplication?: boolean;
  // writeQueue bounds the bytes each stream's writes may hold while they
  // wait for credit, beyond one write waiting alone; WRITE_QUEUE by
  // default.
  writeQueue?: number;
  // streamWindow and connWindow are the receive windows, from STREAM_WINDOW
  // and CONN_WINDOW, the defaults, up to MAX_STREAM_WINDOW and
  // MAX_CONN_WINDOW. The peer starts with the initial credit and the rest
  // arrives with the first credit granted back.
  streamWindow?: number;
  connWindow?: number;
  // onGoAway, if set, is called once the peer says it opens no more
  // streams; the session has then stopped opening too.
  onGoAway?: () => void;
  // compression is set on a connection whose peers both stated the stream
  // encodings feature (spec/compression.md), the codec this side
  // registered: streams of service 0 and 16 to 255 then carry an encoding
  // byte after the service byte.
  compression?: Compression;
  // compressionMemory bounds the bytes this side's compressed streams
  // hold, sending and receiving (spec/compression.md). COMPRESSION_MEMORY
  // by default.
  compressionMemory?: number;
  // compressionIdleMs is how long a compressing stream keeps its encoder
  // without writing. COMPRESSION_IDLE_MS by default.
  compressionIdleMs?: number;
  // plainWrites has this side compress nothing it sends: the streams it
  // opens are uncompressed, whatever they ask, and what it writes on
  // compressed streams its peer opens goes plain (compressionMode "off").
  plainWrites?: boolean;
}

// COMPRESSION_MEMORY is the default bound on what a session's compressing
// streams hold: 4 MiB, about 20 encoders.
export const COMPRESSION_MEMORY = 4 << 20;

// COMPRESSION_IDLE_MS is how long, by default, a compressing stream keeps
// its encoder between writes: then it keeps only its 32 KiB context.
export const COMPRESSION_IDLE_MS = 1000;

// hasEncoding says whether a stream of service carries an encoding byte on
// a connection with the stream encodings feature: core services never do.
const hasEncoding = (service: number) => service === 0 || service >= 16;

// WRITE_QUEUE is the default bound on what a stream's waiting writes hold.
export const WRITE_QUEUE = 1 << 20;

// MAX_SERVICE is the highest service a session routes: services are a byte.
const MAX_SERVICE = 255;

// MAX_PENDING_PONGS bounds the replies kept for PINGs not yet answered. It is
// the Go session's, which matches the four heartbeat slots a peer tracks.
const MAX_PENDING_PONGS = 4;

// SavedSession is an idle session's state: no streams, nothing to send.
export interface SavedSession {
  nextId: number;
  lastPeerId: number;
  connSend: number;
  connRecv: number;
  connCredit: number;
  connLimit: number;
  lastRecv: number;
}

export class Session {
  readonly #rec: Records;
  readonly #cfg: SessionConfig;
  readonly #streams = new Map<number, Stream>();
  readonly #accepted: Stream[] = [];
  readonly #pendingServices = new Map<number, ReturnType<typeof setTimeout>>();
  // #awaitingEncoding holds the service of a stream whose service byte came
  // without its encoding byte.
  readonly #awaitingEncoding = new Map<number, number>();
  // #budget is made with the first compressed stream.
  #budget: CodecBudget | undefined;
  readonly #serviceHandlers = new Map<number, (stream: Stream) => void>();
  readonly #acceptSignal = new Signal();
  readonly #closed: Promise<Error>;
  readonly #writer = new RecordWriter();
  #resolveClosed!: (err: Error) => void;
  #nextId: number;
  #lastPeerId = 0;
  #err: Error | undefined;
  #lastRecv = Date.now();
  #timer: ReturnType<typeof setInterval> | undefined;
  #wasOverdue = false;
  #rtt: number | undefined;
  // #sample is the last round trip measured, and #samples how many were.
  #sample = 0;
  #samples = 0;
  #ping: { data: Bytes; sent: number } | undefined;
  #probe:
    | {
        promise: Promise<void>;
        resolve: () => void;
        reject: (err: Error) => void;
        timer: ReturnType<typeof setTimeout>;
        deadline: number;
      }
    | undefined;

  // Send side: credit for reservations; streams with output; control frames.
  connSend = CONN_WINDOW;
  #ready: Stream[] = [];
  // #staged are the streams with deflate writes gathered for one block,
  // encoded as the session next flushes.
  #staged = new Set<Stream>();
  #windows = new Map<number, number>();
  #resets: number[][] = [];
  // #pongs are the payloads of the PINGs not yet answered, oldest first.
  #pongs: Bytes[] = [];
  #flushScheduled = false;
  #stall: ReturnType<typeof setTimeout> | undefined;
  // #goAway stops opening streams; #goAwayWritten once GOAWAY is out,
  // behind every OPEN; #peerGoAway once the peer's arrived; #ending once a
  // drained session confirms its end.
  #goAway = false;
  #goAwayWritten = false;
  #peerGoAway = false;
  #ending: { ping: Bytes; timer: ReturnType<typeof setTimeout> } | undefined;

  // Receive side: credit the peer still has, consumed bytes not yet granted.
  #connRecv = CONN_WINDOW;
  #connCredit = 0;
  #connLimit = CONN_WINDOW;
  readonly streamWindow: number;
  readonly #connWindow: number;
  readonly writeQueue: number;

  // saved, if given, is the state this session goes on from.
  constructor(rec: Records, cfg: SessionConfig, saved?: SavedSession) {
    this.#rec = rec;
    this.#cfg = cfg;
    this.writeQueue = cfg.writeQueue ?? WRITE_QUEUE;
    if (!Number.isSafeInteger(this.writeQueue) || this.writeQueue < 1)
      throw new RangeError("mux: writeQueue must be a positive integer");
    this.streamWindow = cfg.streamWindow ?? STREAM_WINDOW;
    this.#connWindow = cfg.connWindow ?? CONN_WINDOW;
    if (
      !Number.isSafeInteger(this.streamWindow) ||
      !Number.isSafeInteger(this.#connWindow) ||
      this.streamWindow < STREAM_WINDOW ||
      this.streamWindow > MAX_STREAM_WINDOW ||
      this.#connWindow < CONN_WINDOW ||
      this.#connWindow > MAX_CONN_WINDOW
    )
      throw new RangeError("mux: window out of range");
    this.#nextId = cfg.dialer ? 1 : 2;
    this.#closed = new Promise((resolve) => (this.#resolveClosed = resolve));
    if (saved) {
      this.#nextId = saved.nextId;
      this.#lastPeerId = saved.lastPeerId;
      this.connSend = saved.connSend;
      this.#connRecv = saved.connRecv;
      this.#connCredit = saved.connCredit;
      this.#connLimit = saved.connLimit;
      this.#lastRecv = saved.lastRecv;
    }
    if (cfg.keepAliveMs > 0) {
      this.#timer = setInterval(() => this.#keepAlive(), cfg.keepAliveMs);
      queueMicrotask(() => this.#sendPing());
    }
  }

  // save returns the session's state while it is idle, with no streams and
  // nothing to send; undefined otherwise.
  save(): SavedSession | undefined {
    const idle =
      !this.#err &&
      this.#streams.size === 0 &&
      this.#accepted.length === 0 &&
      this.#ready.length === 0 &&
      this.#windows.size === 0 &&
      this.#resets.length === 0 &&
      this.#pongs.length === 0 &&
      !this.#flushScheduled &&
      !this.#probe &&
      !this.#goAway;
    if (!idle) return undefined;
    return {
      nextId: this.#nextId,
      lastPeerId: this.#lastPeerId,
      connSend: this.connSend,
      connRecv: this.#connRecv,
      connCredit: this.#connCredit,
      connLimit: this.#connLimit,
      lastRecv: this.#lastRecv,
    };
  }

  // silence is how long the peer has sent nothing, in ms.
  silence(): number {
    return Date.now() - this.#lastRecv;
  }

  // kept counts the open streams marked with keep.
  get kept(): number {
    let n = 0;
    for (const st of this.#streams.values()) if (st.kept) n++;
    return n;
  }

  // idleBound is how long the peer may stay silent before the session
  // ends: timeoutMs, or keptTimeoutMs while it carries a kept stream.
  idleBound(): number {
    return this.kept > 0
      ? Math.max(this.#cfg.timeoutMs, this.#cfg.keptTimeoutMs ?? 0)
      : this.#cfg.timeoutMs;
  }

  // overdue reports a session the peer has been silent on for longer than
  // timeoutMs, kept open only by its streams marked with keep: it should
  // take no new stream, while those it carries wait for the path to come
  // back.
  overdue(): boolean {
    return !this.#err && this.silence() > this.#cfg.timeoutMs && this.kept > 0;
  }

  // closed resolves with the reason once the session ends.
  get closed(): Promise<Error> {
    return this.#closed;
  }

  get err(): Error | undefined {
    return this.#err;
  }

  close(): void {
    this.fail(new SessionClosed("closed locally"));
  }

  rtt(): number {
    return this.#rtt ?? 0;
  }

  // rttSample is the last round trip measured, in ms, and how many were,
  // so that a caller polling it sees each sample once.
  rttSample(): { sample: number; count: number } {
    return { sample: this.#sample, count: this.#samples };
  }

  // measure sends a PING for a round-trip sample unless one is outstanding
  // for less than staleMs, which then gives it. It neither waits nor fails
  // the session, as probe does.
  measure(staleMs: number): void {
    if (this.#err || this.#probe) return;
    if (this.#ping && performance.now() - this.#ping.sent < staleMs) return;
    this.#ping = undefined;
    this.#sendPing();
  }

  // probe checks liveness now; concurrent callers share one PING. Other
  // records from the peer do not answer it: they show one direction alive,
  // not the other. A timeout fails the session, unless it carries a stream
  // marked with keep: a path slow for a moment must not cut it, so the
  // probe rejects and leaves the session to keptTimeoutMs, which ends it
  // only once it has been quiet for long.
  probe(timeoutMs: number): Promise<void> {
    if (this.#err) return Promise.reject(this.#err);
    const deadline = performance.now() + timeoutMs;
    const timeout = () => {
      const probe = this.#probe;
      if (probe && this.kept > 0) {
        this.#probe = undefined;
        probe.reject(new SessionClosed("peer timed out"));
        return;
      }
      this.fail(new SessionClosed("peer timed out"));
    };
    if (this.#probe) {
      if (deadline < this.#probe.deadline) {
        clearTimeout(this.#probe.timer);
        this.#probe.timer = setTimeout(timeout, timeoutMs);
        this.#probe.deadline = deadline;
      }
      return this.#probe.promise;
    }
    const { promise, resolve, reject } = Promise.withResolvers<void>();
    this.#probe = { promise, resolve, reject, timer: setTimeout(timeout, timeoutMs), deadline };
    this.#sendPing();
    return promise;
  }

  // streams counts the open streams, ours and the peer's.
  get streams(): number {
    return this.#streams.size;
  }

  openStream(): Stream {
    if (this.#err) throw this.#err;
    if (this.#goAway) throw new GoingAway();
    if (this.#streams.size >= this.#cfg.maxStreams) throw new Error("mux: too many streams");
    const st = new Stream(this, this.#nextId, true);
    this.#nextId += 2;
    this.#streams.set(st.id, st);
    this.markReady(st);
    return st;
  }

  // openServiceStream opens a stream of service; compress asks for its
  // data to be compressed, which it is where the connection has the stream
  // encodings feature, service is 0 or 16 to 255, and this side compresses
  // (plainWrites unset).
  openServiceStream(service: number, compress = false): Stream {
    compress &&= !this.#cfg.plainWrites;
    const st = this.openStream();
    const codec = this.#cfg.compression;
    const encoded = codec !== undefined && hasEncoding(service);
    // The service and encoding bytes go in one write, so in one DATA frame,
    // as they are, whatever the stream's encoding.
    const head = encoded ? Uint8Array.of(service, compress ? 1 : 0) : Uint8Array.of(service);
    void st.writeHead(head).catch(() => st.reset(CODE_REFUSED));
    if (encoded && compress) st.setEncoding(1, codec, this.#compressionBudget(codec));
    return st;
  }

  // compressionUsed is what the session's compressing streams hold.
  get compressionUsed(): number {
    return this.#budget?.used ?? 0;
  }

  #compressionBudget(codec: Compression): CodecBudget {
    this.#budget ??= codec.budget(
      this.#cfg.compressionMemory ?? COMPRESSION_MEMORY,
      this.#cfg.compressionIdleMs ?? COMPRESSION_IDLE_MS,
    );
    return this.#budget;
  }

  // Handlers must hand off the stream without blocking further records.
  // The session keeps only the services registered, at most MAX_SERVICE.
  registerService(service: number, handler: (stream: Stream) => void): void {
    if (!Number.isInteger(service) || service < 1 || service > MAX_SERVICE)
      throw new Error("mux: invalid internal service");
    this.#serviceHandlers.set(service, handler);
  }

  async acceptStream(): Promise<Stream> {
    for (;;) {
      if (this.#err) throw this.#err;
      const st = this.#accepted.shift();
      if (st) return st;
      await this.#acceptSignal.wait();
    }
  }

  // receive handles one decrypted record, in order.
  receive(record: Bytes): void {
    if (this.#err) return;
    this.#lastRecv = Date.now();
    try {
      if (record.length === 0 || record.length > MAX_RECORD) throw new MalformedFrame();
      for (let off = 0; off < record.length; ) {
        const [f, next] = parseFrame(record, off);
        this.#handle(f.type, f.stream, f.data, f.n);
        off = next;
      }
    } catch (e) {
      this.fail(e instanceof ProtocolError ? e : new ProtocolError((e as Error).message));
    }
  }

  // goAway stops opening streams on the session and tells the peer to stop
  // too. Streams already open carry on; the session ends with
  // SessionDrained once both sides have gone away and every stream ended.
  goAway(): void {
    if (this.#goAway || this.#err) return;
    this.#goAway = true;
    this.#scheduleFlush();
  }

  get goingAway(): boolean {
    return this.#goAway;
  }

  fail(err: Error): void {
    if (this.#err) return;
    // Once this side went away and its streams all ended, nothing of its
    // own is lost however the path ends: a drained peer closes it as soon
    // as it has everything. A protocol violation still counts as one.
    if (this.#goAwayWritten && this.#streams.size === 0 && !(err instanceof ProtocolError))
      err = new SessionDrained();
    this.#err = err;
    clearInterval(this.#timer);
    clearTimeout(this.#stall);
    clearTimeout(this.#ending?.timer);
    clearTimeout(this.#probe?.timer);
    this.#probe?.reject(err);
    this.#probe = undefined;
    this.#ping = undefined;
    for (const timer of this.#pendingServices.values()) clearTimeout(timer);
    this.#pendingServices.clear();
    this.#awaitingEncoding.clear();
    for (const st of this.#streams.values()) st.fail(err);
    this.#streams.clear();
    this.#acceptSignal.notify();
    this.#rec.close();
    this.#resolveClosed(err);
  }

  // markStaged has st's gathered writes encoded at the next flush: after
  // the current task, so that the writes of one task share a block.
  markStaged(st: Stream): void {
    this.#staged.add(st);
    this.#scheduleFlush();
  }

  markReady(st: Stream): void {
    if (st.queued) return;
    st.queued = true;
    this.#ready.push(st);
    this.#scheduleFlush();
  }

  queueWindow(id: number, n: number): void {
    this.#windows.set(id, (this.#windows.get(id) ?? 0) + n);
    this.#scheduleFlush();
  }

  queueReset(id: number, code: number): void {
    this.#resets.push([id, code]);
    this.#windows.delete(id);
    this.#scheduleFlush();
  }

  // creditConn returns consumed or discarded bytes to the peer's connection
  // window, in batches.
  creditConn(n: number): void {
    this.#connCredit += n;
    if (this.#connCredit < grantBatch(this.#connLimit)) return;
    const grant = widen(this.#connCredit, this.#connLimit, this.#connWindow);
    this.#connLimit = this.#connWindow;
    this.queueWindow(0, grant);
    this.#connRecv += grant;
    this.#connCredit = 0;
  }

  // addConnSend returns connection credit and lets waiting writers retry.
  addConnSend(n: number): void {
    this.connSend += n;
    clearTimeout(this.#stall);
    this.#stall = undefined;
    this.#wakeAll();
  }

  armStall(): void {
    this.#stall ??= setTimeout(() => {
      // A peer that sent nothing all along has not stopped reading: its
      // path is silent. Carrying a kept stream, the session is the idle
      // rule's to end; the stall is judged again once the peer is heard.
      if (this.kept > 0 && this.silence() >= this.#cfg.stallTimeoutMs) {
        this.#stall = undefined;
        this.armStall();
        return;
      }
      this.fail(new SessionClosed("peer stopped reading"));
    }, this.#cfg.stallTimeoutMs);
  }

  // #wakeAll lets writers waiting for connection credit retry.
  #wakeAll(): void {
    for (const st of this.#streams.values()) st.wake();
  }

  remove(id: number): void {
    this.#finishService(id);
    this.#streams.delete(id);
    this.#windows.delete(id);
    // The last stream may leave the session drained.
    if (this.#goAway) this.#scheduleFlush();
  }

  #scheduleFlush(): void {
    if (this.#flushScheduled || this.#err) return;
    this.#flushScheduled = true;
    nextTask(() => {
      this.#flushScheduled = false;
      this.#flush();
    });
  }

  #flush(): void {
    for (const st of this.#staged) st.flushStage();
    this.#staged.clear();
    const w = this.#writer;
    while (!this.#err) {
      this.#fill(w);
      if (w.len === 0) break;
      this.#rec.write(w.buf.subarray(0, w.len));
      w.len = 0;
    }
    this.#endIfDrained();
  }

  // #endIfDrained closes a session with nothing left to carry once a PONG
  // shows the peer has read all it wrote: closing sooner could cost the
  // peer the last of it.
  #endIfDrained(): void {
    if (
      this.#err ||
      this.#ending ||
      !this.#goAwayWritten ||
      !this.#peerGoAway ||
      this.#streams.size !== 0
    )
      return;
    // A PING of its own, written after all the rest: an earlier one's
    // PONG would not show the rest was read. A peer that never answers
    // leaves after the idle timeout, which counts as drained too.
    const ping = crypto.getRandomValues(new Uint8Array(8));
    const timer = setTimeout(
      () => this.fail(new SessionClosed("drain unanswered")),
      this.#cfg.timeoutMs,
    );
    this.#ending = { ping, timer };
    const w = new RecordWriter();
    w.frame({ type: FrameType.Ping, stream: 0, data: ping });
    this.#rec.write(w.buf.subarray(0, w.len));
  }

  #unopened(): boolean {
    for (const st of this.#streams.values()) if (st.unopened) return true;
    return false;
  }

  // #fill packs control frames, then stream output in round-robin turns of
  // at most QUANTUM bytes.
  #fill(w: RecordWriter): void {
    while (this.#pongs.length > 0 && w.room >= 10) {
      w.frame({ type: FrameType.Pong, stream: 0, data: this.#pongs.shift()! });
    }
    while (this.#resets.length > 0 && w.room >= MAX_CONTROL) {
      const [stream, n] = this.#resets.shift()!;
      w.frame({ type: FrameType.Reset, stream: stream!, n: n! });
    }
    for (const [stream, n] of this.#windows) {
      if (w.room < MAX_CONTROL) break;
      w.frame({ type: FrameType.Window, stream, n });
      this.#windows.delete(stream);
    }
    while (this.#ready.length > 0 && w.room > DATA_HEADER) {
      const st = this.#ready.shift()!;
      st.queued = false;
      if (st.removed) continue;
      st.frameOutput(w, QUANTUM);
      if (st.hasOutput) this.markReady(st);
    }
    // GOAWAY follows every OPEN this side sent: the peer takes each stream
    // opened before it.
    if (this.#goAway && !this.#goAwayWritten && w.room >= 2 && !this.#unopened()) {
      w.frame({ type: FrameType.GoAway, stream: 0 });
      this.#goAwayWritten = true;
    }
  }

  #keepAlive(): void {
    if (this.silence() > this.idleBound()) {
      this.fail(new SessionClosed("peer timed out"));
      return;
    }
    const overdue = this.overdue();
    if (overdue && !this.#wasOverdue) this.#cfg.onOverdue?.();
    this.#wasOverdue = overdue;
    this.#sendPing();
  }

  #sendPing(): void {
    if (this.#err || this.#ping) return;
    const data = crypto.getRandomValues(new Uint8Array(8));
    this.#ping = { data, sent: performance.now() };
    const w = new RecordWriter();
    w.frame({ type: FrameType.Ping, stream: 0, data });
    this.#rec.write(w.buf.subarray(0, w.len));
  }

  #handle(type: number, id: number, data: Bytes | undefined, n: number | undefined): void {
    switch (type) {
      case FrameType.Ping:
        // A reply is kept for every PING until written. A PING past the
        // bound is more than the sender tracks: keep the newest, which is
        // the sender's current ping, and drop the oldest.
        if (this.#pongs.length === MAX_PENDING_PONGS) this.#pongs.shift();
        this.#pongs.push(data!.slice());
        this.#scheduleFlush();
        return;
      case FrameType.Pong:
        if (this.#ending && data!.every((byte, i) => byte === this.#ending!.ping[i])) {
          this.fail(new SessionDrained());
          return;
        }
        if (this.#ping && data!.every((byte, i) => byte === this.#ping!.data[i])) {
          // Coarse browser clocks can read a local round trip as 0; a
          // measured path must still count as measured.
          const sample = Math.max(performance.now() - this.#ping.sent, 0.01);
          this.#rtt = this.#rtt === undefined ? sample : this.#rtt + (sample - this.#rtt) / 8;
          this.#sample = sample;
          this.#samples++;
          this.#ping = undefined;
          clearTimeout(this.#probe?.timer);
          this.#probe?.resolve();
          this.#probe = undefined;
        }
        return;
      case FrameType.Open:
        this.#handleOpen(id);
        return;
      case FrameType.GoAway: {
        if (this.#peerGoAway) throw new ProtocolError("duplicate goaway");
        this.#peerGoAway = true;
        this.goAway();
        // It may be the last thing the session waited for.
        this.#scheduleFlush();
        const onGoAway = this.#cfg.onGoAway;
        if (onGoAway) queueMicrotask(onGoAway);
        return;
      }
      case FrameType.Window:
        if (id === 0) {
          if (this.connSend + n! > MAX_CONN_WINDOW)
            throw new ProtocolError("connection window beyond maximum");
          this.addConnSend(n!);
          return;
        }
        break;
      case FrameType.Data:
        if (data!.length > this.#connRecv) throw new ProtocolError("data beyond connection window");
        this.#connRecv -= data!.length;
    }
    const st = this.#streams.get(id);
    if (!st) {
      if (!this.#wasUsed(id)) throw new ProtocolError("frame for unknown stream");
      // In flight when the stream ended: return its connection credit.
      if (type === FrameType.Data) this.creditConn(data!.length);
      return;
    }
    switch (type) {
      case FrameType.Data:
        if (this.#pendingServices.has(id) && data!.length > 0) {
          let rest = data!;
          let consumed = 0;
          let service = this.#awaitingEncoding.get(id);
          if (service === undefined) {
            service = rest[0]!;
            rest = rest.subarray(1);
            consumed++;
          }
          if (this.#cfg.compression && hasEncoding(service)) {
            if (rest.length === 0) {
              // The encoding byte is still to come, within the same wait.
              this.#awaitingEncoding.set(id, service);
              st.receiveData(rest, consumed);
              return;
            }
            const encoding = rest[0]!;
            if (encoding > 1) throw new ProtocolError("unknown stream encoding");
            rest = rest.subarray(1);
            consumed++;
            const codec = this.#cfg.compression;
            st.setEncoding(encoding, codec, codec && this.#compressionBudget(codec));
            if (this.#cfg.plainWrites) st.writePlainOnly();
          }
          this.#finishService(id);
          st.receiveData(rest, consumed);
          if (service === 0) {
            if (this.#cfg.refuseApplication || this.#accepted.length >= this.#cfg.acceptBacklog)
              st.reset(CODE_REFUSED);
            else {
              this.#accepted.push(st);
              this.#acceptSignal.notify();
            }
          } else {
            const handler = this.#serviceHandlers.get(service);
            if (handler) handler(st);
            else st.reset(CODE_REFUSED);
          }
        } else st.receiveData(data!);
        return;
      case FrameType.Window:
        st.receiveWindow(n!);
        return;
      case FrameType.Close:
        if (this.#pendingServices.has(id)) st.reset(CODE_REFUSED);
        else st.receiveClose();
        return;
      case FrameType.Reset:
        st.receiveReset(new ResetError(n!, true));
        return;
    }
  }

  #handleOpen(id: number): void {
    if (this.#peerGoAway) throw new ProtocolError("open after goaway");
    if (id % 2 === this.#nextId % 2 || id <= this.#lastPeerId)
      throw new ProtocolError("bad stream id");
    this.#lastPeerId = id;
    // A peer that keeps opening while refusals pile up is flooding us.
    if (this.#resets.length >= this.#cfg.maxStreams)
      throw new ProtocolError("too many refused streams");
    if (
      this.#streams.size >= this.#cfg.maxStreams ||
      this.#accepted.length + this.#pendingServices.size >= this.#cfg.acceptBacklog
    ) {
      this.queueReset(id, CODE_REFUSED);
      return;
    }
    const st = new Stream(this, id, false);
    this.#streams.set(id, st);
    if (this.#cfg.serviceTimeoutMs) {
      this.#pendingServices.set(
        id,
        setTimeout(() => st.reset(CODE_REFUSED), this.#cfg.serviceTimeoutMs),
      );
    } else {
      this.#accepted.push(st);
      this.#acceptSignal.notify();
    }
  }

  #finishService(id: number): void {
    clearTimeout(this.#pendingServices.get(id));
    this.#pendingServices.delete(id);
    this.#awaitingEncoding.delete(id);
  }

  #wasUsed(id: number): boolean {
    return id % 2 === this.#nextId % 2 ? id < this.#nextId : id <= this.#lastPeerId;
  }
}
