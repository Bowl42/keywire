import type { Bytes } from "../noise/crypto.ts";
import { ByteQueue } from "./byte-queue.ts";
import {
  type CodecBudget,
  type CodecReader,
  type CodecWriter,
  type Compression,
  CompressionError,
  CompressionMemoryError,
  MAX_BLOCK,
} from "./codec.ts";
import { ProtocolError, ResetError, StreamClosed, WriteQueueFull } from "./errors.ts";
import {
  CODE_CANCEL,
  CODE_REFUSED,
  DATA_HEADER,
  FrameType,
  grantBatch,
  MAX_CONTROL,
  MAX_STREAM_WINDOW,
  type RecordWriter,
  STREAM_WINDOW,
  widen,
} from "./frame.ts";
import type { Session } from "./session.ts";
import { Signal } from "./signal.ts";

// WriteMode is how a write goes: as it is (an uncompressed stream, or a
// stream's head), or in plain or deflate blocks, as setWriteCompression
// said when it was called.
enum WriteMode {
  Raw,
  Plain,
  Deflate,
}

interface Waiting {
  data: Bytes | undefined;
  off: number;
  mode: WriteMode;
  // charge is what the write counts against the write queue's limit.
  charge: number;
  resolve: () => void;
  reject: (err: unknown) => void;
}

const DONE: Waiting = {
  data: undefined,
  off: 0,
  mode: WriteMode.Raw,
  charge: 0,
  resolve: () => {},
  reject: () => {},
};

// Stages gather a compressed stream's deflate writes, MAX_BLOCK bytes at
// most, until the session flushes or the stage is full, so that the
// writes of one task go in one block; spare ones are kept, a few.
const spareStages: Bytes[] = [];
const SPARE_STAGES = 4;

// WAITING_COST is what a waiting write counts against the write queue's
// limit beyond its bytes, for the queue's own record of it: without it,
// many tiny writes would hold far more than the limit.
const WAITING_COST = 64;

// Stream is a reliable, ordered byte stream. write resolves once the data is
// buffered within the flow-control windows, like a socket; connection errors
// surface on later calls. Concurrent writes are serialized in call order.
// Writes that wait for credit hold the session's writeQueue bytes at most,
// beyond one write waiting alone; one more resets the stream and is
// rejected with WriteQueueFull, rather than leave a gap in what it carries.
export class Stream {
  readonly id: number;
  // peer is the static key of the device at the other end, once known.
  peer: Bytes | undefined;
  queued = false;
  removed = false;
  // kept marks a stream a liveness probe must not cut (keep).
  kept = false;
  // #ended are told once the stream is removed, both sides done with it.
  #ended: (() => void)[] = [];
  readonly #s: Session;
  readonly #signal = new Signal();
  #needOpen: boolean;
  readonly #out = new ByteQueue();
  #sendWindow = STREAM_WINDOW;
  #closeWrite = false;
  #finWritten = false;
  #recv: Bytes[] = [];
  #recvLen = 0;
  #recvWindow = STREAM_WINDOW;
  #recvLimit = STREAM_WINDOW;
  #credit = 0;
  #recvFin = false;
  // #closed gives up reading: data that comes is dropped and its credit
  // returned, until the peer closes.
  #closed = false;
  #err: Error | undefined;
  // Writes waiting for credit, in call order; one with no data closes the
  // write side.
  #waiting: Waiting[] = [];
  #waitHead = 0;
  #waitingCharge = 0;
  #closing: Promise<void> | undefined;
  #pumping = false;
  // encoding is the stream's encoding byte (spec/compression.md): 0, or 1
  // for deflate blocks, which #reader and #writer decode and encode.
  #encoding = 0;
  #reader: CodecReader | undefined;
  #writer: CodecWriter | undefined;
  #budget: CodecBudget | undefined;
  #compressWrites = true;
  #plainOnly = false;
  // #stage holds deflate writes not yet encoded, #staged bytes of it;
  // while it does, nothing is waiting.
  #stage: Bytes | undefined;
  #staged = 0;
  // #creditWaited is set when a block had to wait for credit, until it
  // is encoded.
  #creditWaited = false;
  #reading: Promise<unknown> = Promise.resolve();
  #compressionErr: CompressionError | CompressionMemoryError | undefined;

  constructor(s: Session, id: number, needOpen: boolean) {
    this.#s = s;
    this.id = id;
    this.#needOpen = needOpen;
  }

  // unopened reports whether the stream's OPEN is still to be written.
  get unopened(): boolean {
    return this.#needOpen;
  }

  get hasOutput(): boolean {
    return this.#out.length > 0 || this.#needOpen || (this.#closeWrite && !this.#finWritten);
  }

  // setEncoding gives the stream its encoding, before any data of the
  // application is read or written; for encoding 1, compression is the
  // registered codec, and budget the connection's, which bounds what its
  // compressing streams hold.
  setEncoding(
    encoding: number,
    compression: Compression | undefined,
    budget: CodecBudget | undefined,
  ): void {
    if (encoding !== 1) return;
    if (!compression || !budget) throw new ProtocolError("compressed stream without a codec");
    this.#encoding = encoding;
    this.#reader = compression.reader(() => this.#readRaw(), budget);
    this.#writer = compression.writer(budget);
    this.#budget = budget;
  }

  // compressed says the stream carries deflate blocks (encoding 1) both
  // ways: it was opened asking for compression, on a connection whose
  // peers both support it.
  get compressed(): boolean {
    return this.#encoding === 1;
  }

  // setWriteCompression turns compression of later writes on or off, on a
  // compressed stream; data written with it off goes as plain blocks,
  // outside the compression context, as secrets should
  // (spec/compression.md, Security). It is on from the start, unless this
  // side compresses nothing it sends (writePlainOnly).
  setWriteCompression(on: boolean): void {
    this.#compressWrites = on && !this.#plainOnly;
  }

  // writePlainOnly has every later write go plain, whatever
  // setWriteCompression asks: this side compresses nothing it sends.
  writePlainOnly(): void {
    this.#plainOnly = true;
    this.#compressWrites = false;
  }

  // read resolves with the next chunk, or null once the peer has closed. A
  // compressed stream whose peer sent a malformed block is reset with code
  // 0, and its reads reject with CompressionError.
  read(): Promise<Bytes | null> {
    if (!this.#reader) return this.#readRaw();
    const next = this.#reading.then(() => this.#readDecoded());
    this.#reading = next.catch(() => {});
    return next;
  }

  async #readDecoded(): Promise<Bytes | null> {
    if (this.#compressionErr) throw this.#compressionErr;
    if (this.#err) throw this.#err;
    if (this.#closed) throw new StreamClosed();
    try {
      const data = await this.#reader!.read();
      this.#endIfDrained();
      return data;
    } catch (e) {
      if (e instanceof CompressionError && !this.#compressionErr) {
        this.#compressionErr = e;
        this.reset(CODE_CANCEL);
      }
      if (e instanceof CompressionMemoryError && !this.#compressionErr) {
        this.#compressionErr = e;
        this.reset(CODE_REFUSED);
      }
      if (e instanceof CompressionError || e instanceof CompressionMemoryError) throw e;
      // The reader was closed under a waiting read: the stream's own
      // error is the one to report.
      if (this.#err) throw this.#err;
      if (this.#closed) throw new StreamClosed();
      throw e;
    }
  }

  async #readRaw(): Promise<Bytes | null> {
    for (;;) {
      if (this.#err) throw this.#err;
      if (this.#closed) throw new StreamClosed();
      const chunk = this.#recv.shift();
      if (chunk) {
        this.#recvLen -= chunk.length;
        this.#grant(chunk.length);
        return chunk;
      }
      if (this.#recvFin) return null;
      await this.#signal.wait();
    }
  }

  // write buffers synchronously when nothing is waiting ahead of it, so
  // writes in one task share records; otherwise it queues behind them.
  write(data: Bytes): Promise<void> {
    return this.#write(data, false);
  }

  // writeHead writes the stream's service and encoding bytes, as they are.
  writeHead(head: Bytes): Promise<void> {
    return this.#write(head, true);
  }

  #write(data: Bytes, raw: boolean): Promise<void> {
    if (this.#err) return Promise.reject(this.#err);
    // The mode is fixed now, however long the write waits.
    const mode =
      raw || !this.#writer
        ? WriteMode.Raw
        : this.#compressWrites
          ? WriteMode.Deflate
          : WriteMode.Plain;
    // A compressed write is encoded a block at a time as credit allows
    // (#encode); while it waits, it holds only the caller's data.
    if (this.#writer && (this.#closeWrite || this.#closing))
      return Promise.reject(new Error("mux: write side closed"));
    let off = 0;
    let alone = this.#waitHead === this.#waiting.length;
    if (alone) {
      try {
        if (mode === WriteMode.Deflate) off = this.#gather(data);
        else if (this.#flushStage()) off = this.#put(data, 0, mode);
        else alone = false;
      } catch (e) {
        return Promise.reject(e);
      }
      if (off === data.length) return Promise.resolve();
    }
    const charge = data.length - off + WAITING_COST;
    if (!alone && this.#waitingCharge + charge > this.#s.writeQueue) {
      this.reset(CODE_CANCEL);
      return Promise.reject(new WriteQueueFull());
    }
    return this.#wait(data, off, charge, mode);
  }

  // closeWrite tells the peer no more data follows, after buffered data.
  closeWrite(): Promise<void> {
    try {
      this.#flushStage();
    } catch (e) {
      return Promise.reject(e);
    }
    if (this.#waitHead < this.#waiting.length) {
      this.#closing ??= this.#wait(undefined, 0, 0, WriteMode.Raw);
      return this.#closing;
    }
    try {
      this.#close();
      return Promise.resolve();
    } catch (e) {
      return Promise.reject(e);
    }
  }

  #close(): void {
    if (this.#err) throw this.#err;
    if (this.#closeWrite) return;
    this.#closeWrite = true;
    this.#writer?.close();
    this.#s.markReady(this);
  }

  // #wait queues a write behind the others, to finish as credit arrives.
  #wait(data: Bytes | undefined, off: number, charge: number, mode: WriteMode): Promise<void> {
    const { promise, resolve, reject } = Promise.withResolvers<void>();
    this.#waitingCharge += charge;
    this.#waiting.push({ data, off, mode, charge, resolve, reject });
    void this.#pump();
    return promise;
  }

  // #pump finishes the waiting writes in order, each once credit lets it.
  async #pump(): Promise<void> {
    if (this.#pumping) return;
    this.#pumping = true;
    while (this.#waitHead < this.#waiting.length) {
      const w = this.#waiting[this.#waitHead]!;
      try {
        if (!w.data) this.#close();
        else {
          const off = this.#put(w.data, w.off, w.mode);
          this.#waitingCharge -= off - w.off;
          w.charge -= off - w.off;
          w.off = off;
          if (w.off < w.data.length) {
            await this.#signal.wait();
            continue;
          }
        }
        w.resolve();
      } catch (e) {
        w.reject(e);
      }
      this.#waitingCharge -= w.charge;
      // Shifting a long array costs its length; drop finished writes in
      // bulk instead.
      this.#waiting[this.#waitHead++] = DONE;
      if (this.#waitHead === this.#waiting.length) {
        this.#waiting = [];
        this.#waitHead = 0;
      } else if (this.#waitHead >= 1024 && this.#waitHead * 2 >= this.#waiting.length) {
        this.#waiting = this.#waiting.slice(this.#waitHead);
        this.#waitHead = 0;
      }
    }
    this.#pumping = false;
  }

  // #gather takes a deflate write in: whole blocks of it are encoded at
  // once when nothing is gathered, the rest is copied into the stage,
  // encoded once full or as the session flushes. It returns how much of
  // data it took; what it did not must wait, behind what the stage could
  // not send.
  #gather(data: Bytes): number {
    if (this.#err) throw this.#err;
    if (this.#closeWrite) throw new Error("mux: write side closed");
    let off = 0;
    while (off < data.length) {
      if (this.#staged === 0 && data.length - off >= MAX_BLOCK) {
        const end = off + Math.floor((data.length - off) / MAX_BLOCK) * MAX_BLOCK;
        const next = this.#encode(this.#writer!, data.subarray(0, end), off, true);
        if (next < end) return next;
        off = next;
        continue;
      }
      if (!this.#stage) {
        // The stage counts in the connection's budget; without room, the
        // write is encoded at once, a block of its own.
        if (!this.#budget!.reserve(MAX_BLOCK)) return this.#encode(this.#writer!, data, off, true);
        this.#stage = spareStages.pop() ?? new Uint8Array(MAX_BLOCK);
      }
      const n = Math.min(data.length - off, MAX_BLOCK - this.#staged);
      this.#stage.set(data.subarray(off, off + n), this.#staged);
      this.#staged += n;
      off += n;
      if (this.#staged === MAX_BLOCK && !this.#flushStage()) return off;
    }
    if (this.#staged > 0) this.#s.markStaged(this);
    return off;
  }

  // flushStage encodes what the stage gathered, as the session flushes.
  flushStage(): void {
    try {
      this.#flushStage();
    } catch {
      // The stream was reset: its writes see the error.
    }
  }

  // #flushStage encodes the stage as one block, if credit allows, and
  // reports whether it is empty; what credit does not allow waits, first
  // in line.
  #flushStage(): boolean {
    if (this.#staged === 0) return true;
    const stage = this.#stage!;
    const size = this.#staged;
    let off: number;
    try {
      off = this.#encode(this.#writer!, stage.subarray(0, size), 0, true);
    } catch (e) {
      this.#dropStage();
      throw e;
    }
    if (off < size) {
      const rest = stage.slice(off, size);
      const charge = rest.length + WAITING_COST;
      this.#waitingCharge += charge;
      this.#waiting.splice(this.#waitHead, 0, {
        data: rest,
        off: 0,
        mode: WriteMode.Deflate,
        charge,
        resolve: () => {},
        reject: () => {},
      });
      void this.#pump();
    }
    this.#dropStage();
    return off === size;
  }

  #dropStage(): void {
    if (this.#stage) {
      if (spareStages.length < SPARE_STAGES) spareStages.push(this.#stage);
      this.#budget!.release(MAX_BLOCK);
    }
    this.#stage = undefined;
    this.#staged = 0;
  }

  // #put buffers as much of data from off as the windows allow, encoded
  // where the stream is compressed, and returns the new offset.
  #put(data: Bytes, off: number, mode: WriteMode): number {
    return mode !== WriteMode.Raw && this.#writer
      ? this.#encode(this.#writer, data, off, mode === WriteMode.Deflate)
      : this.#reserve(data, off);
  }

  // #encode encodes blocks of data from off, each only once the stream and
  // connection credit cover the most it can take, so that a block goes
  // whole and nothing is encoded ahead of credit; the block is then
  // charged what it took. It returns the new offset.
  #encode(w: CodecWriter, data: Bytes, off: number, compress: boolean): number {
    if (this.#err) throw this.#err;
    if (this.#closeWrite) throw new Error("mux: write side closed");
    let wrote = false;
    while (off < data.length) {
      const size = Math.min(MAX_BLOCK, data.length - off);
      const need = w.plan(size, compress);
      if (this.#sendWindow < need || this.#s.connSend < need) {
        if (this.#s.connSend < need) this.#s.armStall();
        this.#creditWaited = true;
        break;
      }
      let parts: Bytes[];
      try {
        parts = w.block(data.subarray(off, off + size), !this.#creditWaited);
        this.#creditWaited = false;
      } catch (e) {
        this.reset(CODE_CANCEL);
        throw e;
      }
      for (const p of parts) {
        this.#sendWindow -= p.length;
        this.#s.connSend -= p.length;
        this.#out.write(p);
      }
      off += size;
      wrote = true;
    }
    if (wrote) this.#s.markReady(this);
    return off;
  }

  // #reserve buffers as much of data from off as the windows allow and
  // returns the new offset.
  #reserve(data: Bytes, off: number): number {
    if (this.#err) throw this.#err;
    if (this.#closeWrite) throw new Error("mux: write side closed");
    const n = Math.min(data.length - off, this.#sendWindow, this.#s.connSend);
    if (this.#s.connSend === 0) this.#s.armStall();
    if (n === 0) return off;
    this.#sendWindow -= n;
    this.#s.connSend -= n;
    this.#out.write(n === data.length ? data : data.subarray(off, off + n));
    this.#s.markReady(this);
    return off + n;
  }

  // replyAndClose sends a one-byte answer and closes, without waiting for
  // credit: a peer withholding it gets a reset instead.
  replyAndClose(status: number): void {
    if (this.#err || this.#closeWrite) return;
    if (this.#sendWindow === 0 || this.#s.connSend === 0) {
      this.reset(CODE_REFUSED);
      return;
    }
    this.#sendWindow--;
    this.#s.connSend--;
    this.#out.write(Uint8Array.of(status));
    this.#closeWrite = true;
    this.#s.markReady(this);
  }

  // close ends the stream gracefully: what was written still reaches the
  // peer, followed by the end of the stream, while data from the peer is
  // dropped until it closes too. It resolves once the end is queued behind
  // waiting writes. reset ends a stream at once instead, discarding what
  // was not yet sent.
  close(): Promise<void> {
    if (!this.#closed && !this.#err) {
      this.#closed = true;
      const n = this.#recvLen;
      this.#recv = [];
      this.#recvLen = 0;
      if (n > 0) this.#grant(n);
      // Nothing more is read: the decoder's state goes.
      this.#reader?.close();
      this.#signal.notify();
    }
    return this.closeWrite();
  }

  // keep marks the stream as one whose loss matters: it carries what the
  // application wrote, or a whole connection. A session with such a stream
  // open outlives a missed probe, and a stall while the peer is silent; it
  // ends for silence only after keptTimeoutMs.
  keep(): void {
    this.kept = true;
  }

  // reset aborts both directions; code is an integer from 0 to MAX_VARINT.
  reset(code: number): void {
    if (!Number.isSafeInteger(code) || code < 0)
      throw new RangeError("mux: reset code must be an integer from 0 to 2^53-1");
    if (this.#err || this.removed) return;
    this.receiveReset(new ResetError(code, false));
    // A stream whose open was never written is unknown to the peer, and a
    // reset for it would be a protocol violation.
    if (!this.#needOpen) this.#s.queueReset(this.id, code);
  }

  wake(): void {
    this.#signal.notify();
  }

  fail(err: Error): void {
    if (this.#err) return;
    this.#err = err;
    this.#dropStage();
    this.#writer?.close();
    // The decoder's state goes too, and what the bound counts for it; a
    // read waiting on it fails with the stream's error.
    this.#reader?.close();
    this.#signal.notify();
  }

  // frameOutput writes OPEN, up to quantum bytes of DATA and a due CLOSE.
  frameOutput(w: RecordWriter, quantum: number): void {
    if (this.#needOpen) {
      w.frame({ type: FrameType.Open, stream: this.id });
      this.#needOpen = false;
    }
    for (let sent = 0; this.#out.length > 0 && sent < quantum && w.room > DATA_HEADER; ) {
      const data = this.#out.peek(Math.min(quantum - sent, w.room - DATA_HEADER));
      w.frame({ type: FrameType.Data, stream: this.id, data });
      this.#out.discard(data.length);
      sent += data.length;
    }
    if (this.#out.length === 0 && this.#closeWrite && !this.#finWritten && w.room >= MAX_CONTROL) {
      w.frame({ type: FrameType.Close, stream: this.id });
      this.#finWritten = true;
      this.#maybeRemove();
    }
  }

  receiveData(data: Bytes, consumed = 0): void {
    if (this.#recvFin) throw new ProtocolError("data after close");
    if (data.length + consumed > this.#recvWindow)
      throw new ProtocolError("data beyond stream window");
    this.#recvWindow -= data.length + consumed;
    if (consumed) this.#grant(consumed);
    if (this.#closed) {
      // close gave up reading: drop the data, returning its credit.
      if (data.length > 0) this.#grant(data.length);
    } else if (data.length > 0) {
      this.#recv.push(data);
      this.#recvLen += data.length;
    }
    this.#signal.notify();
  }

  receiveWindow(n: number): void {
    if (this.#sendWindow + n > MAX_STREAM_WINDOW)
      throw new ProtocolError("stream window beyond maximum");
    this.#sendWindow += n;
    this.#signal.notify();
  }

  receiveClose(): void {
    if (this.#recvFin) throw new ProtocolError("duplicate close");
    this.#recvFin = true;
    this.#endIfDrained();
    this.#maybeRemove();
    this.#signal.notify();
  }

  // receiveReset ends the stream and returns the credit its buffers held:
  // unsent output was never counted by the peer, unread input was.
  receiveReset(err: ResetError): void {
    this.fail(err);
    if (this.#out.length > 0) this.#s.addConnSend(this.#out.length);
    if (this.#recvLen > 0) this.#s.creditConn(this.#recvLen);
    this.#out.clear();
    this.#recv = [];
    this.#recvLen = 0;
    this.#remove();
  }

  #grant(n: number): void {
    this.#s.creditConn(n);
    this.#credit += n;
    if (this.#credit < grantBatch(this.#recvLimit) || this.#recvFin || this.removed) return;
    const grant = widen(this.#credit, this.#recvLimit, this.#s.streamWindow);
    this.#recvLimit = this.#s.streamWindow;
    this.#s.queueWindow(this.id, grant);
    this.#recvWindow += grant;
    this.#credit = 0;
  }

  #maybeRemove(): void {
    if (this.#finWritten && this.#recvFin) this.#remove();
  }

  #remove(): void {
    if (this.removed) return;
    this.removed = true;
    this.#writer?.close();
    this.#endIfDrained();
    this.#s.remove(this.id);
    for (const f of this.#ended.splice(0)) f();
  }

  // onRemoved calls f once the stream is removed: at once if it is.
  onRemoved(f: () => void): void {
    if (this.removed) f();
    else this.#ended.push(f);
  }

  // #endIfDrained has the decoder give its state up where no block can
  // come any more: the peer closed, and all it sent was taken. Reads then
  // return what was decoded, and the end.
  #endIfDrained(): void {
    if (this.#recvFin && this.#recvLen === 0) this.#reader?.endIfIdle();
  }
}
