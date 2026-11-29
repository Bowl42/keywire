import { expect, test } from "vitest";
import vectors from "../../../../testdata/vectors/urls.json";
import { checkUrl, validEndpoint } from "./urls.ts";

test("takes and refuses the shared endpoint URLs", () => {
  for (const u of vectors.endpoint.valid) expect(validEndpoint(u), u).toBe(true);
  for (const c of vectors.endpoint.invalid)
    expect(validEndpoint(c.url), `${c.url}: ${c.why}`).toBe(false);
});

test("checkUrl names a refused URL only when it is short enough to be one", () => {
  expect(() => checkUrl("http://a.example")).toThrow(/http:\/\/a\.example/);
  const huge = `ws://${"a".repeat(1 << 20)}`;
  let message = "";
  try {
    checkUrl(huge);
  } catch (e) {
    message = (e as Error).message;
  }
  expect(message.length).toBeGreaterThan(0);
  expect(message.length).toBeLessThan(256);
});
