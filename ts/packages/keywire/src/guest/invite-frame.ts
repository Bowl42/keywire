import { KeywireError } from "../errors.ts";
import type { Stream } from "../mux/stream.ts";

const maxFrame = 64 * 1024;

export class InviteFrames {
  #chunk: Uint8Array = new Uint8Array(0);
  #offset = 0;

  constructor(private readonly stream: Stream) {}

  async read(): Promise<Uint8Array<ArrayBuffer>> {
    const header = new Uint8Array(4);
    await this.#readInto(header);
    const size = new DataView(header.buffer).getUint32(0);
    if (size > maxFrame) throw new KeywireError("refused");
    const body = new Uint8Array(size);
    await this.#readInto(body);
    return body;
  }

  async write(body: Uint8Array<ArrayBuffer>): Promise<void> {
    if (body.length > maxFrame) throw new KeywireError("refused");
    const frame = new Uint8Array(4 + body.length);
    new DataView(frame.buffer).setUint32(0, body.length);
    frame.set(body, 4);
    await this.stream.write(frame);
  }

  async #readInto(buffer: Uint8Array): Promise<void> {
    for (let offset = 0; offset < buffer.length; ) {
      if (this.#offset === this.#chunk.length) {
        const chunk = await this.stream.read();
        if (!chunk) throw new Error("keywire: truncated invite frame");
        this.#chunk = chunk;
        this.#offset = 0;
      }
      const size = Math.min(buffer.length - offset, this.#chunk.length - this.#offset);
      buffer.set(this.#chunk.subarray(this.#offset, this.#offset + size), offset);
      this.#offset += size;
      offset += size;
    }
  }
}
