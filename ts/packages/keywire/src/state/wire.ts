// State's framing: a 4-byte big-endian length and an Envelope, at most a
// bound fixed before any of it is read, decoded in one strict form: the
// Envelope closed, every message within a body open to fields it does not
// declare (spec/state.md, 5.1, 5.6). Go: internal/statewire.
import {
  create,
  type DescField,
  type DescMessage,
  type MessageInitShape,
  toBinary,
} from "@bufbuild/protobuf";
import { type Envelope, EnvelopeSchema } from "../gen/keywire/state/v1/state_pb.ts";
import type { Stream } from "../mux/stream.ts";
import { type Closed, decodeClosed } from "../strict-proto.ts";
import { InvalidExchange } from "./errors.ts";
import { MAX_TRAILER } from "./limits.ts";
import { BATCH_ENTRIES, BUCKETS } from "./shared.ts";

export const VERSION = 1;
export const MAX_TRACE = 578;

function validTrace(parent: string, state: string): boolean {
  if (
    parent.length !== 55 ||
    !/^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$/.test(parent) ||
    /^0{32}$/.test(parent.slice(3, 35)) ||
    /^0{16}$/.test(parent.slice(36, 52))
  )
    return false;
  if (state === "") return true;
  if (state.length > 512) return false;
  const members = state.split(",");
  if (members.length > 32) return false;
  const keys = new Set<string>();
  for (const member of members) {
    const m = member.replace(/^[ \t]+|[ \t]+$/g, "");
    if (/[^\x20-\x7e]/.test(m)) return false;
    const at = m.indexOf("=");
    if (at < 1) return false;
    const key = m.slice(0, at);
    const value = m.slice(at + 1);
    if (
      !/^(?:[a-z][a-z0-9_*/-]{0,255}|[a-z0-9][a-z0-9_*/-]{0,240}@[a-z][a-z0-9_*/-]{0,13})$/.test(
        key,
      ) ||
      !/^[\x20-\x2b\x2d-\x3c\x3e-\x7e]{0,255}[\x21-\x2b\x2d-\x3c\x3e-\x7e]$/.test(value) ||
      keys.has(key)
    )
      return false;
    keys.add(key);
  }
  return true;
}

const requests = new Set([
  "info",
  "subscribe",
  "subscribeLog",
  "readLog",
  "command",
  "readOutcome",
  "query",
  "readBlob",
  "writeBlob",
  "openChannel",
  "syncOpen",
  "subscribeFeed",
  "readFeed",
]);
export const MAX_CODE = 64;
export const MAX_MESSAGE = 256;
export const MAX_VERSIONS = 16;
// MAX_VARIANT bounds a blob read's variant, in bytes.
export const MAX_VARIANT = 64;

const utf8 = new TextEncoder();
const strictUTF8 = new TextDecoder("utf-8", { fatal: true });

function validUTF8(b: Uint8Array): boolean {
  try {
    strictUTF8.decode(b);
    return true;
  } catch {
    return false;
  }
}

// validCode reports whether code is a Failure or rejection code: 1 to
// MAX_CODE bytes of [a-z0-9_].
export function validCode(code: string): boolean {
  return code.length >= 1 && code.length <= MAX_CODE && /^[a-z0-9_]+$/.test(code);
}

// validMessage reports whether m is at most MAX_MESSAGE bytes of UTF-8.
export function validMessage(m: string): boolean {
  return m.length <= MAX_MESSAGE && utf8.encode(m).length <= MAX_MESSAGE;
}

// rejection checks the code and message a Node answered with, as Go's
// client does: anything else breaks the protocol.
export function rejection(code: string, message: string): { code: string; message: string } {
  if (!validCode(code) || !validMessage(message))
    throw new InvalidExchange("a code or message out of bounds");
  return { code, message };
}

// Reset codes of a State's streams.
export const CODE_INVALID = 0;
export const CODE_REFUSED = 1;
export const CODE_NOT_READY = 2;
// CODE_SLOW cuts off a feed subscriber that took no batch for the Node's
// FeedStall: it resumes from its cursor.
export const CODE_SLOW = 3;

// Counts bound the repeated fields a receiver takes.
export interface Counts {
  pageEntries: number;
  maxCollections: number;
}

export function closedForm(c: Counts): Closed {
  return {
    most: (f: DescField) => {
      switch (`${f.parent.typeName}.${f.name}`) {
        case "keywire.state.v1.Info.versions":
        case "keywire.state.v1.Failure.supported":
          return MAX_VERSIONS;
        case "keywire.state.v1.RowBatch.rows":
        case "keywire.state.v1.LogBatch.entries":
        case "keywire.state.v1.FeedBatch.entries":
          return c.pageEntries;
        case "keywire.state.v1.CollectionDigests.buckets":
          return BUCKETS;
        case "keywire.state.v1.SyncSummary.collections":
          return c.maxCollections;
        case "keywire.state.v1.SyncBatch.entries":
          return BATCH_ENTRIES;
      }
      return 0;
    },
    // The Envelope is closed; every message within a body is open
    // (spec/state.md, 5.6).
    open: (m: DescMessage) => m.typeName !== EnvelopeSchema.typeName,
  };
}

// decodeEnvelope decodes one Envelope's bytes, refusing any other form.
export function decodeEnvelope(b: Uint8Array, closed: Closed): Envelope {
  let env: Envelope;
  try {
    env = decodeClosed(EnvelopeSchema, b, closed);
  } catch {
    throw new InvalidExchange("a malformed state message");
  }
  if (env.body.case === undefined) throw new InvalidExchange("a state message with no body");
  if (
    env.body.case === "trace" &&
    (b.length > MAX_TRACE || !validTrace(env.body.value.parent, env.body.value.state))
  )
    throw new InvalidExchange("an invalid trace context");
  return env;
}

export function encodeEnvelope(env: Envelope): Uint8Array<ArrayBuffer> {
  const body = toBinary(EnvelopeSchema, env);
  const out = new Uint8Array(4 + body.length);
  new DataView(out.buffer).setUint32(0, body.length);
  out.set(body, 4);
  return out;
}

export type Body = MessageInitShape<typeof EnvelopeSchema>["body"];

// Conv is one stream of the service as its opener or responder speaks it:
// the first message each side sends carries the version.
export class Conv {
  #chunk: Uint8Array = new Uint8Array(0);
  #offset = 0;
  #wrote = false;
  #read = false;
  receivedTrace = false;
  // lastSize is the length of the message read last.
  lastSize = 0;
  // lastVersion is the version field of the message read last, decoded or
  // not, if it came first in it as every Envelope's does; else undefined.
  lastVersion: number | undefined;

  // maxName bounds the name in a request's head (spec/state.md, 5.1).
  constructor(
    readonly stream: Stream,
    readonly bound: number,
    readonly closed: Closed,
    readonly maxName = 65535,
  ) {}

  // send writes one message.
  async send(body: Body): Promise<void> {
    const env = create(EnvelopeSchema, { body } as MessageInitShape<typeof EnvelopeSchema>);
    if (!this.#wrote) {
      env.version = VERSION;
      this.#wrote = true;
    }
    const frame = encodeEnvelope(env);
    if (frame.length - 4 > this.bound) throw new InvalidExchange("a state message past its bound");
    await this.stream.write(frame);
  }

  // recv reads the next message, or null if the stream ended at a message
  // boundary. The first carries the version, later ones none. A message of
  // another version throws VersionError, for the responder to answer.
  // Only recvRequest allows a first trace context.
  async recv(allowTrace = false): Promise<Envelope | null> {
    const env = await this.raw(allowTrace ? "firstRequest" : "message");
    if (env === null) return null;
    if (env.body.case === "trace" && (!allowTrace || this.#read))
      throw new InvalidExchange("an unexpected trace context");
    const first = !this.#read;
    this.#read = true;
    if (first !== (env.version !== 0) || (first && env.version !== VERSION))
      throw new VersionError(env);
    return env;
  }

  // recvRequest consumes optional context under the caller's existing deadline.
  async recvRequest(): Promise<Envelope | null> {
    let env = await this.recv(true);
    if (env?.body.case === "trace") {
      this.receivedTrace = true;
      env = await this.raw("afterTrace");
      if (!env || !requests.has(env.body.case!))
        throw new InvalidExchange("no request after trace context");
    }
    return env;
  }

  // raw reads the next message. In firstRequest mode, another version
  // is refused on its prefix alone so the responder can answer at once.
  // After trace, version and trace tags are refused before their contents
  // are read or a frame buffer is allocated.
  async raw(mode: "message" | "firstRequest" | "afterTrace" = "message"): Promise<Envelope | null> {
    const header = new Uint8Array(4);
    if (!(await this.#readInto(header, true))) return null;
    const size = new DataView(header.buffer).getUint32(0);
    if (size > this.bound) throw new InvalidExchange("a state message past its bound");
    this.lastSize = size;
    this.lastVersion = undefined;
    // The prefix is fixed-size; identify trace before allocating its frame.
    let body = new Uint8Array(16);
    let off = 0;
    // grow makes room in body for n bytes, keeping what was read.
    const grow = (n: number) => {
      if (n <= body.length) return;
      const b = new Uint8Array(Math.min(size, Math.max(n, 2 * body.length)));
      b.set(body.subarray(0, off));
      body = b;
    };
    const readVarint = async (end: number): Promise<number> => {
      let value = 0;
      for (let i = 0; i < 5; i++) {
        if (off >= end) throw new InvalidExchange("a state message cut short");
        grow(off + 1);
        await this.#readInto(body.subarray(off, off + 1), false);
        const byte = body[off++]!;
        value += (byte & 127) * 2 ** (7 * i);
        if (byte < 128) {
          if ((i > 0 && byte === 0) || value > 0xffffffff)
            throw new InvalidExchange("a malformed state varint");
          return value;
        }
      }
      throw new InvalidExchange("a malformed state varint");
    };
    // requestHead reads a command's, query's or channel open's head, as a
    // Go Node does (spec/state.md, 5.1): the body's length, which ends
    // the message, its fields before the payload, and the payload's tag
    // and length, at most 96 + maxName bytes; what follows the payload, or
    // the fields before it when it is absent, is its trailer, refused past
    // MAX_TRAILER before any of the rest is read or the frame allocated.
    const requestHead = async (payload: number, command: boolean) => {
      const most = 96 + this.maxName;
      if ((await readVarint(size)) !== size - off)
        throw new InvalidExchange("a request's body not ending its message");
      let previous = 0;
      let trailer = 0;
      while (off < size) {
        const at = off;
        const field = await readVarint(size);
        const number = Math.floor(field / 8);
        if (number > payload) {
          trailer = size - at;
          break;
        }
        if (field % 8 !== 2 || number <= previous) throw new InvalidExchange("a malformed request");
        previous = number;
        const n = await readVarint(size);
        if (n === 0 || n > size - off) throw new InvalidExchange("a malformed request");
        if (number === payload) {
          trailer = size - off - n;
          break;
        }
        if (command && number === 1 ? n !== 16 : n > this.maxName)
          throw new InvalidExchange("a malformed request");
        if (off + n > most) throw new InvalidExchange("a request's head past its bound");
        grow(off + n);
        await this.#readInto(body.subarray(off, off + n), false);
        if (!(command && number === 1) && !validUTF8(body.subarray(off, off + n)))
          throw new InvalidExchange("a request's name not UTF-8");
        off += n;
      }
      if (off > most || trailer > MAX_TRAILER)
        throw new InvalidExchange("a request's head or trailer past its bound");
    };
    let tag = await readVarint(size);
    if (mode === "afterTrace" && (tag >>> 3 === 1 || tag >>> 3 === 36))
      throw new InvalidExchange("an unexpected version or trace after trace context");
    if (tag === 8) {
      this.lastVersion = await readVarint(size);
      if (
        mode === "firstRequest" &&
        !this.#read &&
        this.lastVersion !== 0 &&
        this.lastVersion !== VERSION
      )
        throw new VersionError(create(EnvelopeSchema, { version: this.lastVersion }));
      tag = await readVarint(size);
    }
    if (mode !== "message" && (tag === 50 || tag === 58 || tag === 82))
      await requestHead(tag === 50 ? 3 : 2, tag === 50);
    if (tag >>> 3 === 36) {
      if (size > MAX_TRACE) throw new InvalidExchange("a trace message past its bound");
      if (tag !== 290) throw new InvalidExchange("a malformed trace tag");
    }
    const prefix = body.subarray(0, off);
    body = new Uint8Array(size);
    body.set(prefix);
    // skip reads the value of a field TraceContext does not declare, of
    // wire type wire, checking it is well formed.
    const skip = async (wire: number): Promise<void> => {
      let n: number;
      switch (wire) {
        case 0:
          // A shortest-form varint of up to 10 bytes.
          for (let i = 0; ; i++) {
            if (i === 10 || off >= size) throw new InvalidExchange("a malformed state varint");
            await this.#readInto(body.subarray(off, off + 1), false);
            const c = body[off++]!;
            if ((i === 9 && c > 1) || (i > 0 && c === 0))
              throw new InvalidExchange("a malformed state varint");
            if (c < 128) return;
          }
        case 1:
          n = 8;
          break;
        case 5:
          n = 4;
          break;
        case 2:
          n = await readVarint(size);
          break;
        default:
          throw new InvalidExchange("a malformed trace field");
      }
      if (n > size - off) throw new InvalidExchange("an invalid trace field length");
      await this.#readInto(body.subarray(off, off + n), false);
      off += n;
    };
    if (tag === 290) {
      const length = await readVarint(size);
      if (length !== size - off) throw new InvalidExchange("an invalid trace length");
      let previous = 0;
      while (off < size) {
        const field = await readVarint(size);
        const number = Math.floor(field / 8);
        if (number < 1 || number < previous || (number === previous && number <= 2))
          throw new InvalidExchange("a malformed trace field");
        previous = number;
        if (number > 2) {
          // A field TraceContext does not declare, within the bound.
          await skip(field % 8);
          continue;
        }
        if (field !== 10 && field !== 18) throw new InvalidExchange("a malformed trace field");
        const n = await readVarint(size);
        if (n > size - off || (field === 10 ? n !== 55 : n < 1 || n > 512))
          throw new InvalidExchange("an invalid trace field length");
        await this.#readInto(body.subarray(off, off + n), false);
        off += n;
      }
    } else {
      await this.#readInto(body.subarray(off), false);
    }
    return decodeEnvelope(body, this.closed);
  }

  // #readInto fills buffer, or returns false if the stream ended before any
  // of it and atBoundary allows that.
  async #readInto(buffer: Uint8Array, atBoundary: boolean): Promise<boolean> {
    for (let off = 0; off < buffer.length; ) {
      if (this.#offset === this.#chunk.length) {
        const chunk = await this.stream.read();
        if (!chunk) {
          if (atBoundary && off === 0) return false;
          throw new IncompleteExchange("a state message cut short");
        }
        this.#chunk = chunk;
        this.#offset = 0;
      }
      const n = Math.min(buffer.length - off, this.#chunk.length - this.#offset);
      buffer.set(this.#chunk.subarray(this.#offset, this.#offset + n), off);
      this.#offset += n;
      off += n;
    }
    return true;
  }
}

export class IncompleteExchange extends InvalidExchange {}

// VersionError is a message of a version the other side does not speak.
export class VersionError extends InvalidExchange {
  constructor(readonly env: Envelope) {
    super("a state message of another version");
  }
}
