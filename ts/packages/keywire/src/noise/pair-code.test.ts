import { describe, expect, test } from "vitest";
import codes from "../../../../../testdata/vectors/pairing/codes.json";
import { pairingCode } from "./pair-code.ts";
import { fromHex } from "./testutil.ts";

describe("pairing code vectors", () => {
  for (const v of codes.vectors) {
    test(v.hash, async () => {
      expect(await pairingCode(fromHex(v.hash))).toBe(v.code);
    });
  }
});
