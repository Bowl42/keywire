import { afterEach, expect, it, vi } from "vitest";
import type { Conn } from "../conn.ts";
import type { RelayOptions } from "../relay.ts";
import { RelaySessions } from "./relay-sessions.ts";

const options = {} as RelayOptions;
const url = "wss://relay.test/ws";
function connection() {
  const closed = Promise.withResolvers<Error>();
  return {
    closed: closed.promise,
    rtt: () => 0,
    close: vi.fn(() => closed.resolve(new Error("closed"))),
  } as unknown as Conn;
}
afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});

it("shares an opening session across Nodes and reuses it while open", async () => {
  const conn = connection();
  const opening = Promise.withResolvers<Conn>();
  const dial = vi.fn().mockReturnValueOnce(opening.promise).mockResolvedValue(conn);
  const sessions = new RelaySessions(dial);
  const one = sessions.get(url, options);
  const two = sessions.get(url, options);
  await Promise.resolve();
  expect(dial).toHaveBeenCalledOnce();
  opening.resolve(conn);
  expect(await one).toBe(conn);
  expect(await two).toBe(conn);
  expect(await sessions.get(url, options)).toBe(conn);
  expect(dial).toHaveBeenCalledOnce();
  conn.close();
  await conn.closed;
  await sessions.get(url, options);
  expect(dial).toHaveBeenCalledTimes(2);
  sessions.close();
});

it("cancels only the departing waiter while another Node needs the handshake", async () => {
  const opening = Promise.withResolvers<Conn>();
  const dial = vi.fn((_url: string, _opts: RelayOptions) => opening.promise);
  const sessions = new RelaySessions(dial);
  const controller = new AbortController();
  const one = sessions.get(url, { ...options, signal: controller.signal });
  const cancelled = expect(one).rejects.toThrow("cancelled");
  const two = sessions.get(url, options);
  await Promise.resolve();
  controller.abort();
  await cancelled;
  expect(dial.mock.calls[0]![1].signal!.aborted).toBe(false);
  const conn = connection();
  opening.resolve(conn);
  expect(await two).toBe(conn);
  expect(conn.close).not.toHaveBeenCalled();
  sessions.close();
  expect(conn.close).toHaveBeenCalledOnce();
});

it("aborts the last waiter and closes a session that finishes after cancellation", async () => {
  const opening = Promise.withResolvers<Conn>();
  const dial = vi.fn((_url: string, _opts: RelayOptions) => opening.promise);
  const sessions = new RelaySessions(dial);
  const controller = new AbortController();
  const pending = sessions.get(url, { ...options, signal: controller.signal });
  const cancelled = expect(pending).rejects.toThrow("cancelled");
  await Promise.resolve();
  controller.abort();
  await cancelled;
  expect(dial.mock.calls[0]![1].signal!.aborted).toBe(true);
  const conn = connection();
  opening.resolve(conn);
  await vi.waitFor(() => expect(conn.close).toHaveBeenCalledOnce());
  sessions.close();
});

it("backs off failed sessions and closes URLs removed from the roster", async () => {
  vi.useFakeTimers();
  const conn = connection();
  const dial = vi.fn().mockRejectedValueOnce(new Error("offline")).mockResolvedValue(conn);
  const sessions = new RelaySessions(dial);
  await expect(sessions.get(url, options)).rejects.toThrow("offline");
  await expect(sessions.get(url, options)).rejects.toThrow("offline");
  await vi.advanceTimersByTimeAsync(1000);
  expect(await sessions.get(url, options)).toBe(conn);
  sessions.retain(new Set([url]));
  expect(conn.close).not.toHaveBeenCalled();
  sessions.retain(new Set());
  expect(conn.close).toHaveBeenCalledOnce();
});

it("probes each open shared relay once, skips handshakes, and tolerates failed probes", async () => {
  const live = connection();
  const dead = connection();
  Object.assign(live, { probe: vi.fn().mockResolvedValue(undefined) });
  Object.assign(dead, { probe: vi.fn().mockRejectedValue(new Error("peer timed out")) });
  const opening = Promise.withResolvers<Conn>();
  const sessions = new RelaySessions(
    vi
      .fn()
      .mockResolvedValueOnce(live)
      .mockResolvedValueOnce(dead)
      .mockReturnValueOnce(opening.promise),
  );
  await sessions.get(url, options);
  await sessions.get("wss://dead.test/ws", options);
  const pending = sessions.get("wss://opening.test/ws", options);
  const cancelled = expect(pending).rejects.toThrow("cancelled");
  await sessions.probe(3000);
  expect(live.probe).toHaveBeenCalledExactlyOnceWith(3000);
  expect(dead.probe).toHaveBeenCalledExactlyOnceWith(3000);
  sessions.close();
  // Let the cancelled injected dialer settle so its waiter can complete.
  opening.resolve(connection());
  await cancelled;
});

it("releases losing carriers while preserving a carrier shared by another target", async () => {
  const conn = connection();
  const sessions = new RelaySessions(vi.fn().mockResolvedValue(conn));
  await sessions.get(url, options);
  await sessions.get(url, options);
  sessions.release(url, conn);
  expect(conn.close).not.toHaveBeenCalled();
  sessions.release(url, conn);
  expect(conn.close).toHaveBeenCalledOnce();
});

it("network event bursts preserve backoff and permit a retry after one second", async () => {
  vi.useFakeTimers();
  const conn = connection();
  const dial = vi
    .fn()
    .mockRejectedValueOnce(new Error("offline"))
    .mockRejectedValueOnce(new Error("offline"))
    .mockResolvedValue(conn);
  const sessions = new RelaySessions(dial);
  await expect(sessions.get(url, options)).rejects.toThrow("offline");
  await vi.advanceTimersByTimeAsync(1000);
  await expect(sessions.get(url, options)).rejects.toThrow("offline");
  for (let i = 0; i < 10; i++) {
    sessions.networkChanged();
    await expect(sessions.get(url, options)).rejects.toThrow("offline");
  }
  expect(dial).toHaveBeenCalledTimes(2);
  await vi.advanceTimersByTimeAsync(1000);
  expect(await sessions.get(url, options)).toBe(conn);
  sessions.release(url, conn);
});
