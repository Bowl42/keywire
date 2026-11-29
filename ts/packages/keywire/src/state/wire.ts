// State's framing: a 4-byte big-endian length and an Envelope, at most a
// bound fixed before any of it is read, decoded in one strict, closed form
// (spec/state.md, 5.1). Go: internal/statewire.
import { create, type DescField, type MessageInitShape, toBinary } from "@bufbuild/protobuf";
import { type Envelope, EnvelopeSchema } from "../gen/keywire/state/v1/state_pb.ts";
import type { Stream } from "../mux/stream.ts";
import { type Closed, decodeClosed } from "../strict-proto.ts";
import { InvalidExchange } from "./errors.ts";
import { BATCH_ENTRIES, BUCKETS } from "./shared.ts";

export const VERSION = 1;
export const MAX_CODE = 64;
export const MAX_MESSAGE = 256;
export const MAX_VERSIONS = 16;
// MAX_VARIANT bounds a blob read's variant, in bytes.
export const MAX_VARIANT = 64;

const utf8 = new TextEncoder();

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
  // lastSize is the length of the message read last.
  lastSize = 0;
  // lastVersion is the version field of the message read last, decoded or
  // not, if it came first in it as every Envelope's does; else undefined.
  lastVersion: number | undefined;

  constructor(
    readonly stream: Stream,
    readonly bound: number,
    readonly closed: Closed,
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
  // another version is returned as it is with versionError set, for the
  // responder to answer.
  async recv(): Promise<Envelope | null> {
    const env = await this.raw();
    if (env === null) return null;
    const first = !this.#read;
    this.#read = true;
    if (first !== (env.version !== 0) || (first && env.version !== VERSION))
      throw new VersionError(env);
    return env;
  }

  // raw reads the next message, checking nothing of its version.
  async raw(): Promise<Envelope | null> {
    const header = new Uint8Array(4);
    if (!(await this.#readInto(header, true))) return null;
    const size = new DataView(header.buffer).getUint32(0);
    if (size > this.bound) throw new InvalidExchange("a state message past its bound");
    this.lastSize = size;
    const body = new Uint8Array(size);
    await this.#readInto(body, false);
    this.lastVersion = leadingVersion(body);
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
          throw new InvalidExchange("a state message cut short");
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

// leadingVersion is the version field b begins with, if it does.
function leadingVersion(b: Uint8Array): number | undefined {
  if (b[0] !== 0x08) return undefined;
  let v = 0;
  for (let i = 1, mul = 1; i < b.length && i <= 5; i++, mul *= 128) {
    v += (b[i]! & 0x7f) * mul;
    if (b[i]! < 0x80) return v <= 0xffffffff ? v : undefined;
  }
  return undefined;
}

// VersionError is a message of a version the other side does not speak.
export class VersionError extends InvalidExchange {
  constructor(readonly env: Envelope) {
    super("a state message of another version");
  }
}
