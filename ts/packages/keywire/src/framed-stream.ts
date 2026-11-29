import type { MsgPath } from "./msg-path.ts";
import { CODE_CANCEL, MAX_CONN_WINDOW } from "./mux/frame.ts";
import type { Stream } from "./mux/stream.ts";
import { MAX_MESSAGE } from "./noise/cipher.ts";
import type { Bytes } from "./noise/crypto.ts";

export const MAX_WIRE_MESSAGE = 2 + MAX_MESSAGE;
const MAX_PENDING = MAX_CONN_WINDOW + (1 << 20);

// FramedStream carries bounded messages over a mux stream. Empty messages
// are valid; the handshake or record layer decides what they mean.
export class FramedStream implements MsgPath {
  readonly #stream: Stream;
  #chunk = new Uint8Array(0) as Bytes;
  #offset = 0;
  #pending = 0;
  #err: Error | undefined;
  #onError: (err: Error) => void = () => {};

  constructor(stream: Stream) {
    this.#stream = stream;
  }

  set onError(handler: (err: Error) => void) {
    this.#onError = handler;
    if (this.#err) handler(this.#err);
  }

  async read(): Promise<Bytes> {
    try {
      const ready = this.tryRead();
      if (ready) return ready;
      const header = new Uint8Array(4);
      await this.#readInto(header);
      const length = new DataView(header.buffer).getUint32(0);
      if (length > MAX_WIRE_MESSAGE) throw new Error("keywire: message exceeds limit");
      const body = new Uint8Array(length);
      await this.#readInto(body);
      return body;
    } catch (e) {
      this.#fail(e as Error);
      throw this.#err;
    }
  }

  tryRead(): Bytes | undefined {
    if (this.#err) throw this.#err;
    const available = this.#chunk.length - this.#offset;
    if (available < 4) return undefined;
    const length = new DataView(
      this.#chunk.buffer,
      this.#chunk.byteOffset + this.#offset,
      4,
    ).getUint32(0);
    if (length > MAX_WIRE_MESSAGE) {
      this.#fail(new Error("keywire: message exceeds limit"));
      throw this.#err;
    }
    if (available < 4 + length) return undefined;
    const start = this.#offset + 4;
    this.#offset = start + length;
    return this.#chunk.subarray(start, this.#offset);
  }

  async #readInto(buf: Bytes): Promise<void> {
    if (this.#err) throw this.#err;
    for (let off = 0; off < buf.length; ) {
      if (this.#offset === this.#chunk.length) {
        const chunk = await this.#stream.read();
        if (!chunk) throw new Error("keywire: truncated frame");
        this.#chunk = chunk;
        this.#offset = 0;
      }
      const n = Math.min(buf.length - off, this.#chunk.length - this.#offset);
      buf.set(this.#chunk.subarray(this.#offset, this.#offset + n), off);
      off += n;
      this.#offset += n;
    }
  }

  send(message: Bytes): void {
    if (this.#err) throw this.#err;
    if (message.length > MAX_WIRE_MESSAGE) {
      this.#fail(new Error("keywire: message exceeds limit"));
      throw this.#err;
    }
    const length = 4 + message.length;
    if (this.#pending + length > MAX_PENDING) {
      this.#fail(new Error("keywire: send queue limit exceeded"));
      throw this.#err;
    }
    const frame = new Uint8Array(length);
    new DataView(frame.buffer).setUint32(0, message.length);
    frame.set(message, 4);
    this.#pending += length;
    void this.#stream.write(frame).then(
      () => {
        this.#pending -= length;
      },
      (err: Error) => {
        this.#pending -= length;
        this.#fail(err);
      },
    );
  }

  get pending(): number {
    return this.#pending;
  }

  close(): void {
    this.#fail(new Error("keywire: path closed locally"));
  }

  #fail(err: Error): void {
    if (this.#err) return;
    this.#err = err;
    this.#chunk = new Uint8Array(0);
    this.#stream.reset(CODE_CANCEL);
    this.#onError(err);
  }
}
