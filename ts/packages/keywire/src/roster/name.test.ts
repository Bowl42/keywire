import { expect, test } from "vitest";
import { validName } from "../index.ts";

test("validName takes names a person may be shown", () => {
  expect(validName("Studio Mac")).toBe(true);
  expect(validName("a".repeat(64))).toBe(true);
  expect(validName("a".repeat(65))).toBe(false);
  expect(validName(" phone")).toBe(false);
  expect(validName("pho‮ne")).toBe(false);
  expect(validName("\ud800")).toBe(false);
});
