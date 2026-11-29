import type { Bytes } from "../noise/crypto.ts";

const CHUNK = 16 * 1024;
const EMPTY = new Uint8Array(0);

// spare holds chunks queues gave back, up to SPARE of them (1 MiB), so
// streaming through a queue seldom allocates.
const SPARE = 64;
const spare: Bytes[] = [];

// ByteQueue holds bytes in fixed-size chunks, so small writes share chunks
// and leave as few frames as large ones, and an emptied queue holds none.
export class ByteQueue {
  #chunks: Bytes[] = [];
  #head = 0; // read offset in the first chunk
  #tail = 0; // write offset in the last chunk
  length = 0;

  // write copies data in.
  write(data: Bytes): void {
    for (let off = 0; off < data.length; ) {
      let last = this.#chunks[this.#chunks.length - 1];
      if (!last || this.#tail === CHUNK) {
        last = spare.pop() ?? new Uint8Array(CHUNK);
        this.#chunks.push(last);
        this.#tail = 0;
      }
      const n = Math.min(data.length - off, CHUNK - this.#tail);
      last.set(n === data.length ? data : data.subarray(off, off + n), this.#tail);
      this.#tail += n;
      this.length += n;
      off += n;
    }
  }

  // peek returns up to max contiguous bytes from the front, valid until the
  // next change.
  peek(max: number): Bytes {
    const first = this.#chunks[0];
    if (!first) return EMPTY;
    const end = this.#chunks.length === 1 ? this.#tail : CHUNK;
    return first.subarray(this.#head, Math.min(end, this.#head + max));
  }

  // discard drops n bytes from the front; n is at most the last peek.
  discard(n: number): void {
    this.#head += n;
    this.length -= n;
    const end = this.#chunks.length === 1 ? this.#tail : CHUNK;
    if (this.#head < end) return;
    const done = this.#chunks.shift()!;
    if (spare.length < SPARE) spare.push(done);
    this.#head = 0;
    if (this.#chunks.length === 0) this.#tail = 0;
  }

  clear(): void {
    for (const c of this.#chunks) if (spare.length < SPARE) spare.push(c);
    this.#chunks = [];
    this.#head = this.#tail = 0;
    this.length = 0;
  }
}
