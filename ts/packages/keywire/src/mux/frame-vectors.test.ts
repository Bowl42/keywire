import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { expect, test } from "vitest";
import vectors from "../../../../../testdata/vectors/mux/frames.json";
import { encodeFrame, parseFrame } from "./frame.ts";

test("decodes the shared frame vectors as Go does", () => {
  for (const v of vectors.valid) {
    const b = hexToBytes(v.hex);
    const [f, end] = parseFrame(b, 0);
    expect(end, v.hex).toBe(b.length);
    expect({ type: f.type, stream: f.stream }, v.hex).toEqual({ type: v.type, stream: v.stream });
    if ("n" in v) expect(f.n, v.hex).toBe(v.n);
    if ("data" in v) expect(bytesToHex(f.data!), v.hex).toBe(v.data);
    expect(bytesToHex(encodeFrame(f)), v.hex).toBe(v.hex);
  }
});

test("refuses the shared malformed frames", () => {
  for (const v of vectors.malformed) {
    const b = hexToBytes(v.hex);
    expect(() => {
      for (let off = 0; off < b.length; ) off = parseFrame(b, off)[1];
    }, `${v.hex}: ${v.why}`).toThrow();
  }
});
