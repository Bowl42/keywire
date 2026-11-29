// keywire/compress: the deflate stream codec (spec/compression.md). An
// application registers it with the compression option of dial, pair,
// acceptPath, Client and guest dialing; only then does the device state
// the stream encodings feature, and only then does its bundle carry the
// codec. "keywire compress entry" marks this module in bundles.
import type { Compression } from "../mux/codec.ts";
import { BlockReader, BlockWriter, Budget } from "./block.ts";

export type { CodecReader, CodecWriter, Compression } from "../mux/codec.ts";
export { CompressionError, CompressionMemoryError } from "../mux/codec.ts";

const marker = "keywire compress entry";

// deflate is the codec of encoding 1: blocks of at most 64 KiB, each
// deflated in a context per stream direction with a sync flush, decoded
// strictly.
export const deflate: Compression & { readonly name: string } = {
  name: marker,
  reader: (src, budget) => new BlockReader(src, budget as Budget),
  budget: (limit, idleMs) => new Budget(limit, idleMs),
  writer: (budget) => new BlockWriter(budget as Budget),
};
