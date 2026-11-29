// The core's view of stream compression (spec/compression.md): what a
// codec registered from keywire/compress provides. The core holds no
// codec of its own, so applications that do not register one carry none.
import type { Bytes } from "../noise/crypto.ts";

// CompressionError is every refusal of a compressed stream's data.
export class CompressionError extends Error {
  // why names the rule broken, as the Go decoder names it.
  readonly why: string;
  constructor(why: string) {
    super(`keywire: malformed compressed block (${why})`);
    this.name = "CompressionError";
    this.why = why;
  }
}

// CompressionMemoryError is a compressed stream's read error once decoding
// its next block would hold more than limits.compressionMemory has room
// for, even with other streams' encoders given up: the stream is reset
// with code 1 (refused), and the connection carries on.
export class CompressionMemoryError extends Error {
  constructor() {
    super("keywire: no room within limits.compressionMemory to decode a compressed stream");
    this.name = "CompressionMemoryError";
  }
}

// MAX_BLOCK is the most data one block carries.
export const MAX_BLOCK = 65536;

// CodecReader decodes one direction of a compressed stream from the raw
// chunks its source gives.
export interface CodecReader {
  // read resolves with the next decoded data, or null at the end; it
  // rejects with CompressionError on a malformed block.
  read(): Promise<Bytes | null>;
  // close frees what the reader holds.
  close(): void;
  // endIfIdle frees what the reader holds if it is between blocks with no
  // raw data taken and not decoded, where the caller knows none can come:
  // reads then end.
  endIfIdle(): void;
}

// CodecWriter encodes one direction of a compressed stream, a block at a
// time: plan says the most the next block of size bytes (at most
// MAX_BLOCK) can take on the wire, compressed if compress and the budget
// has room for an encoder, plain otherwise, before anything is encoded;
// block then encodes it so, as its parts, in order, at once after plan;
// creditAtOnce says the credit for it was there without waiting.
export interface CodecWriter {
  plan(size: number, compress: boolean): number;
  block(chunk: Bytes, creditAtOnce: boolean): Bytes[];
  // close frees the encoder and context; later blocks go plain.
  close(): void;
}

// CodecBudget bounds the memory a connection's compressing streams hold
// (limits.compressionMemory); used is what they hold now. reserve takes n
// bytes for a stream's stage of gathered writes if they are free, with
// room for an encoder besides; release gives them back.
export interface CodecBudget {
  readonly used: number;
  reserve(n: number): boolean;
  release(n: number): void;
  // reserveDecode takes n bytes for a decoding direction, from writers'
  // encoders and contexts if it must: a block that arrived must be
  // decoded. It reports false where even that leaves no room.
  reserveDecode(n: number): boolean;
}

// Compression is a stream codec an application registers (keywire/compress
// exports deflate); a device states the stream encodings feature only with
// one. A connection makes one budget, and its compressing streams' writers
// share it.
export interface Compression {
  // reader decodes a direction from src, what it holds counted in budget.
  reader(src: () => Promise<Bytes | null>, budget: CodecBudget): CodecReader;
  // budget bounds memory at limit bytes; a writer idle for idleMs gives its
  // encoder up and keeps its context (never if 0).
  budget(limit: number, idleMs: number): CodecBudget;
  writer(budget: CodecBudget): CodecWriter;
}
