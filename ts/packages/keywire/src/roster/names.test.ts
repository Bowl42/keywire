import { hexToBytes } from "@noble/hashes/utils.js";
import { expect, test } from "vitest";
import vectors from "../../../../../testdata/vectors/roster/names.json";
import { validName } from "./scan.ts";

test("takes the shared valid names and refuses the invalid ones", () => {
  for (const v of vectors.valid) expect(validName(hexToBytes(v.hex)), v.name).toBe(true);
  for (const v of vectors.invalid) expect(validName(hexToBytes(v.hex)), v.why).toBe(false);
});
