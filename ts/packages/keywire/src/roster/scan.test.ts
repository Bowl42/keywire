import { expect, test } from "vitest";
import { scan } from "./scan.ts";

test("refuses a name starting with a byte order mark, as Go does", () => {
  const name = new TextEncoder().encode("\uFEFFnode");
  const payload = Uint8Array.of(8, 5, 16, 1, 50, name.length, ...name);
  expect(() => scan(payload)).toThrow();
});
