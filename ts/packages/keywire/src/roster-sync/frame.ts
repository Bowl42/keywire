import { type DescMessage, type MessageShape, toBinary } from "@bufbuild/protobuf";
import type { Stream } from "../mux/stream.ts";
import { decode } from "../strict-proto.ts";

export const frameLimit = 64 << 10;
export const recordLimit = 2048;

export class FrameLimitError extends Error {
  constructor() {
    super("keywire: sync frame exceeds limit");
  }
}

// RosterFrames reads and writes length-prefixed messages of at most limit
// bytes, allocating no more than each message's length.
export class RosterFrames {
  #chunk: Uint8Array = new Uint8Array(0);
  #offset = 0;
  // lastSize is the length of the message read last.
  lastSize = 0;

  constructor(
    private readonly stream: Stream,
    private readonly limit = frameLimit,
  ) {}

  // read reads one message; precheck, if given, sees its bytes before they
  // are decoded, and may throw to refuse them.
  async read<D extends DescMessage>(
    schema: D,
    precheck?: (body: Uint8Array) => void,
  ): Promise<MessageShape<D>> {
    const header = new Uint8Array(4);
    await this.#readInto(header);
    const size = new DataView(header.buffer).getUint32(0);
    if (size > this.limit) throw new FrameLimitError();
    this.lastSize = size;
    const body = new Uint8Array(size);
    await this.#readInto(body);
    precheck?.(body);
    return decode(schema, body);
  }

  async write<D extends DescMessage>(schema: D, message: MessageShape<D>): Promise<void> {
    const body = toBinary(schema, message);
    if (body.length > this.limit) throw new FrameLimitError();
    const frame = new Uint8Array(4 + body.length);
    new DataView(frame.buffer).setUint32(0, body.length);
    frame.set(body, 4);
    await this.stream.write(frame);
  }

  async end(): Promise<void> {
    if (this.#offset !== this.#chunk.length || (await this.stream.read()) !== null)
      throw new Error("keywire: trailing roster data");
  }

  async #readInto(buffer: Uint8Array): Promise<void> {
    for (let off = 0; off < buffer.length; ) {
      if (this.#offset === this.#chunk.length) {
        const chunk = await this.stream.read();
        if (!chunk) throw new Error("keywire: truncated roster frame");
        this.#chunk = chunk;
        this.#offset = 0;
      }
      const n = Math.min(buffer.length - off, this.#chunk.length - this.#offset);
      buffer.set(this.#chunk.subarray(this.#offset, this.#offset + n), off);
      this.#offset += n;
      off += n;
    }
  }
}
