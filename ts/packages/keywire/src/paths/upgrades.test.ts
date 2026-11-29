import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { probePaths, watchNetwork } from "./upgrades.ts";

let events: EventTarget;
let page: EventTarget & { visibilityState: string };
let connection: EventTarget;
beforeEach(() => {
  vi.useFakeTimers();
  vi.spyOn(Math, "random").mockReturnValue(0.5);
  events = new EventTarget();
  page = Object.assign(new EventTarget(), { visibilityState: "hidden" });
  connection = new EventTarget();
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

it("runs soon, then every jittered 30 seconds, and reschedules after failures", async () => {
  const round = vi.fn().mockRejectedValue(new Error("offline"));
  const probe = probePaths(round);
  await vi.advanceTimersByTimeAsync(1_999);
  expect(round).not.toHaveBeenCalled();
  await vi.advanceTimersByTimeAsync(1);
  expect(round).toHaveBeenCalledOnce();
  await vi.advanceTimersByTimeAsync(29_999);
  expect(round).toHaveBeenCalledOnce();
  await vi.advanceTimersByTimeAsync(1);
  expect(round).toHaveBeenCalledTimes(2);
  probe.stop();
  expect(vi.getTimerCount()).toBe(0);
});

it("shares event and periodic rounds, ignores hidden pages and detaches every listener", async () => {
  const pending = Promise.withResolvers<void>();
  const round = vi
    .fn()
    .mockRejectedValueOnce(new Error("offline"))
    .mockReturnValue(pending.promise);
  const probe = probePaths(round);
  const unwatch = watchNetwork(probe.run, { window: events, document: page, connection });
  page.dispatchEvent(new Event("visibilitychange"));
  expect(round).not.toHaveBeenCalled();
  events.dispatchEvent(new Event("online"));
  await vi.advanceTimersByTimeAsync(0);
  expect(round).toHaveBeenCalledOnce();
  page.visibilityState = "visible";
  page.dispatchEvent(new Event("visibilitychange"));
  connection.dispatchEvent(new Event("change"));
  await vi.advanceTimersByTimeAsync(30_000);
  expect(round).toHaveBeenCalledTimes(2);
  probe.stop();
  unwatch();
  expect(round.mock.calls[1]![0].aborted).toBe(true);
  pending.resolve();
  events.dispatchEvent(new Event("online"));
  events.dispatchEvent(new Event("pageshow"));
  connection.dispatchEvent(new Event("change"));
  page.dispatchEvent(new Event("visibilitychange"));
  await vi.advanceTimersByTimeAsync(60_000);
  expect(round).toHaveBeenCalledTimes(2);
  expect(vi.getTimerCount()).toBe(0);
});

it("checks when a page comes back from the browser's cache", () => {
  const check = vi.fn();
  const unwatch = watchNetwork(check, { window: new EventTarget() });
  unwatch();
  const page = new EventTarget();
  const stop = watchNetwork(check, { window: page });
  page.dispatchEvent(new Event("pageshow"));
  expect(check).toHaveBeenCalledOnce();
  stop();
});
