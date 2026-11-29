// The shared encoder vectors: the TypeScript encoder writes, block for
// block, the bytes the Go encoder wrote (testdata/vectors/compress/encode.json).
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { expect, test } from "vitest";
import vectors from "../../../../../testdata/vectors/compress/encode.json";
import { encodeBlocks } from "./block.ts";

interface EncodeCase {
  name: string;
  messages: string[];
  resets?: number[];
  fast?: number[];
  blocks: string[];
}

test.each((vectors as { cases: EncodeCase[] }).cases.map((c) => [c.name, c] as const))(
  "encodes as Go: %s",
  (_, c) => {
    const blocks = encodeBlocks(c.messages.map(hexToBytes), c.resets ?? [], c.fast ?? []);
    expect(blocks.map(bytesToHex)).toEqual(c.blocks);
  },
);
