import { afterEach, describe, expect, test, vi } from "vitest";
import { type Hold, probeMs, StreamGate } from "./gate.ts";

// full has the gate learn a bound of two: a third stream was refused.
async function full(g: StreamGate): Promise<Hold[]> {
  const held = [await g.wait(true), await g.wait(true)];
  expect((await g.wait(true)).refused()).toBe(true);
  expect(g.ceiling).toBe(2);
  return held;
}

describe("StreamGate", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  test("a request aborted while it waits never gets a place", async () => {
    const g = new StreamGate();
    const held = await full(g);
    const ac = new AbortController();
    const waited = g.wait(false, ac.signal);
    ac.abort(new Error("withdrawn"));
    await expect(waited).rejects.toThrow("withdrawn");
    expect(g.waiting).toBe(0);
    // The place freed goes to no one.
    held[0]!.release();
    expect(g.open).toBe(1);
  });

  test("streams waiting on long-lived ones are let in once the probe is due", async () => {
    vi.useFakeTimers();
    const g = new StreamGate(() => Date.now());
    await full(g);
    let got = false;
    void g.wait(true).then(() => {
      got = true;
    });
    // No stream ends to wake the gate: its own timer does.
    await vi.advanceTimersByTimeAsync(probeMs - 1);
    expect(got).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(got).toBe(true);
    expect(g.ceiling).toBe(3);
  });
});
