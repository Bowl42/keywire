import type { Bytes } from "../noise/crypto.ts";

// A record carries one or more frames:
//
//   type (1 byte) | stream id (uvarint) | body
//
// DATA's body is a uvarint length and the payload, WINDOW's and RESET's a
// uvarint, PING's and PONG's 8 opaque bytes; OPEN, CLOSE and GOAWAY have
// none. Stream 0 is the connection: it carries PING, PONG, GOAWAY and the
// connection WINDOW.
export const FrameType = {
  Data: 0,
  Open: 1,
  Window: 2,
  Close: 3,
  Reset: 4,
  Ping: 5,
  Pong: 6,
  GoAway: 7,
} as const;
export type FrameType = (typeof FrameType)[keyof typeof FrameType];

// MAX_RECORD is the largest record below (a Noise message minus its tag).
export const MAX_RECORD = 65535 - 16;
// MAX_VARINT is the largest value a varint carries, 2^53-1, which every
// implementation holds exactly; its encoding takes at most 8 bytes.
export const MAX_VARINT = Number.MAX_SAFE_INTEGER;
const VARINT_BYTES = 8;
export const MAX_CONTROL = 1 + 2 * VARINT_BYTES;
export const DATA_HEADER = 1 + 2 * VARINT_BYTES;
// QUANTUM is the most one stream sends before others get a turn.
export const QUANTUM = 16 * 1024;

// STREAM_WINDOW and CONN_WINDOW are the unacknowledged data a sender may
// have per stream and per connection before the receiver grants more; a
// receiver may widen its windows up to MAX_STREAM_WINDOW and
// MAX_CONN_WINDOW.
export const STREAM_WINDOW = 1 << 20;
export const CONN_WINDOW = 4 << 20;
export const MAX_STREAM_WINDOW = 16 << 20;
export const MAX_CONN_WINDOW = 64 << 20;

// grantBatch is how much consumed credit accumulates before it is granted
// back: small enough that the sender rarely stalls, large enough that small
// reads do not each cost a frame.
export const grantBatch = (window: number) => window / 8;

// widen is the credit to grant for consumed bytes: those, and once, the rest
// of a window wider than the initial one.
export function widen(consumed: number, limit: number, window: number): number {
  return consumed + window - limit;
}

export const CODE_CANCEL = 0;
export const CODE_REFUSED = 1;

export interface Frame {
  type: FrameType;
  stream: number;
  data?: Bytes;
  n?: number;
}

export class MalformedFrame extends Error {
  constructor() {
    super("mux: malformed frame");
  }
}

// Writer appends frames into one record buffer.
export class RecordWriter {
  readonly buf = new Uint8Array(MAX_RECORD);
  len = 0;

  get room(): number {
    return MAX_RECORD - this.len;
  }

  frame(f: Frame): void {
    this.#byte(f.type);
    this.#uvarint(f.stream);
    switch (f.type) {
      case FrameType.Data:
        this.#uvarint(f.data!.length);
        this.#bytes(f.data!);
        break;
      case FrameType.Ping:
      case FrameType.Pong:
        this.#bytes(f.data!);
        break;
      case FrameType.Window:
      case FrameType.Reset:
        this.#uvarint(f.n!);
    }
  }

  // take returns a copy of the record and resets the writer.
  take(): Bytes {
    const out = this.buf.slice(0, this.len);
    this.len = 0;
    return out;
  }

  #byte(v: number): void {
    this.buf[this.len++] = v;
  }

  #uvarint(v: number): void {
    while (v >= 0x80) {
      this.#byte((v % 0x80) | 0x80);
      v = Math.floor(v / 0x80);
    }
    this.#byte(v);
  }

  #bytes(b: Bytes): void {
    this.buf.set(b, this.len);
    this.len += b.length;
  }
}

export function encodeFrame(f: Frame): Bytes {
  const w = new RecordWriter();
  w.frame(f);
  return w.take();
}

// getUvarint decodes the varint at off. One that is truncated, longer than
// it need be, or beyond MAX_VARINT is malformed.
function getUvarint(b: Bytes, off: number): [value: number, next: number] {
  let v = 0;
  let scale = 1;
  for (let i = off; i < b.length && i < off + VARINT_BYTES; i++) {
    const x = b[i]!;
    v += (x & 0x7f) * scale;
    if (x < 0x80) {
      if (v > MAX_VARINT || (x === 0 && i > off)) break;
      return [v, i + 1];
    }
    scale *= 0x80;
  }
  throw new MalformedFrame();
}

// parseFrame decodes the frame at off; payloads are views into b.
export function parseFrame(b: Bytes, off: number): [Frame, number] {
  if (b.length - off < 2) throw new MalformedFrame();
  const type = b[off]!;
  const [stream, start] = getUvarint(b, off + 1);
  switch (type) {
    case FrameType.Ping:
    case FrameType.Pong:
      if (stream !== 0 || b.length - start < 8) throw new MalformedFrame();
      return [{ type, stream, data: b.subarray(start, start + 8) }, start + 8];
    case FrameType.Data: {
      const [n, p] = getUvarint(b, start);
      if (stream === 0 || n > b.length - p) throw new MalformedFrame();
      return [{ type, stream, data: b.subarray(p, p + n) }, p + n];
    }
    case FrameType.Window:
    case FrameType.Reset: {
      if (type === FrameType.Reset && stream === 0) throw new MalformedFrame();
      const [n, end] = getUvarint(b, start);
      // A WINDOW grants something.
      if (type === FrameType.Window && n === 0) throw new MalformedFrame();
      return [{ type, stream, n }, end];
    }
    case FrameType.Open:
    case FrameType.Close:
      if (stream === 0) throw new MalformedFrame();
      return [{ type, stream }, start];
    case FrameType.GoAway:
      if (stream !== 0) throw new MalformedFrame();
      return [{ type, stream }, start];
    default:
      throw new MalformedFrame();
  }
}
