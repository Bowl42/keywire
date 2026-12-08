import { expect, test } from "vitest";
import { below, faster, pathRttSettings, RttWindow } from "./measured.ts";

test("pathRtt takes its defaults and refuses what cannot work", () => {
  expect(pathRttSettings()).toEqual({
    disabled: false,
    alternates: 2,
    minGainMs: 20,
    minPercent: 30,
    windowMs: 10_000,
  });
  for (const bad of [
    { alternates: 0 },
    { alternates: 5 },
    { alternates: 1.5 },
    { minGainMs: -1 },
    { minPercent: 91 },
    { windowMs: 1999 },
    { disabled: "yes" as unknown as boolean },
  ])
    expect(() => pathRttSettings(bad)).toThrow();
});

test("clearly faster is by 20 ms and by 30% at once", () => {
  const s = pathRttSettings();
  expect(faster(s, 70, 100)).toBe(true);
  expect(faster(s, 71, 100)).toBe(false);
  expect(faster(s, 20, 40)).toBe(true);
  expect(faster(s, 20, 39)).toBe(false);
  expect(below(s, 100)).toBe(70);
  expect(below(s, 40)).toBe(20);
  expect(below(s, 15)).toBe(0);
});

test("a round trip is the median of the last five samples, once there are three", () => {
  const w = new RttWindow();
  w.take({ sample: 10, count: 1 });
  w.take({ sample: 10, count: 1 });
  w.take({ sample: 500, count: 2 });
  expect(w.estimate()).toBeUndefined();
  w.take({ sample: 30, count: 3 });
  expect(w.estimate()).toBe(30);
  for (const [i, sample] of [40, 50, 60].entries()) w.take({ sample, count: 4 + i });
  // 10 has left the window; 500, far off, moves the median little.
  expect(w.estimate()).toBe(50);
});
