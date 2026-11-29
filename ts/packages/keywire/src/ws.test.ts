import { afterEach, expect, test, vi } from "vitest";
import { isKeywireError } from "./errors.ts";
import {
  CLOSE_INCOMPATIBLE,
  chooseSubprotocol,
  INCOMPATIBLE_REASON,
  SUBPROTOCOL,
  WsPath,
} from "./ws.ts";

class Socket {
  static last: Socket;
  protocol = SUBPROTOCOL;
  binaryType = "";
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onclose: (() => void) | null = null;
  onmessage: (() => void) | null = null;
  close = vi.fn();
  constructor() {
    Socket.last = this;
  }
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

test("cancels a pending WebSocket open and clears its deadline", async () => {
  vi.stubGlobal("WebSocket", Socket);
  vi.useFakeTimers();
  const controller = new AbortController();
  const pending = WsPath.open("ws://cancel.test", 1024, 10_000, controller.signal);
  const rejected = expect(pending).rejects.toThrow("cancelled");
  controller.abort();
  await rejected;
  expect(Socket.last.close).toHaveBeenCalledOnce();
  expect(Socket.last.onopen).toBeNull();
  expect(vi.getTimerCount()).toBe(0);
});

test("refuses an already cancelled dial before opening a socket", async () => {
  vi.stubGlobal("WebSocket", Socket);
  const controller = new AbortController();
  controller.abort();
  expect(() => WsPath.open("ws://cancel.test", 1024, 10_000, controller.signal)).toThrow();
});

test("removes cancellation after open so the winner remains connected", async () => {
  vi.stubGlobal("WebSocket", Socket);
  const controller = new AbortController();
  const pending = WsPath.open("ws://winner.test", 1024, 10_000, controller.signal);
  Socket.last.onopen!();
  const path = await pending;
  controller.abort();
  expect(Socket.last.close).not.toHaveBeenCalled();
  path.close();
  expect(Socket.last.close).toHaveBeenCalledOnce();
});

test("a close with 4002 fails the path as incompatible-version, another close plainly", async () => {
  vi.stubGlobal("WebSocket", Socket);
  for (const [code, incompatible] of [
    [CLOSE_INCOMPATIBLE, true],
    [1000, false],
  ] as const) {
    const pending = WsPath.open("ws://close.test", 1024, 10_000);
    Socket.last.onopen!();
    const path = await pending;
    (Socket.last.onclose as unknown as (e: { code: number }) => void)({ code });
    const failed = await path.read().catch((e: unknown) => e);
    expect(isKeywireError(failed, "incompatible-version")).toBe(incompatible);
  }
});

test("a server takes keywire.v1, and another keywire version only to refuse it", () => {
  expect(SUBPROTOCOL).toBe("keywire.v1");
  expect(chooseSubprotocol(["keywire.v2", " keywire.v1"])).toBe("keywire.v1");
  expect(chooseSubprotocol(["other.v1", " keywire.v3", "keywire.v2"])).toBe("keywire.v3");
  for (const offered of [[], ["other.v1"], ["keywire.v"], ["keywire.vx"], ["keywire.v1234567890"]])
    expect(chooseSubprotocol(offered)).toBeUndefined();
  expect([CLOSE_INCOMPATIBLE, INCOMPATIBLE_REASON]).toEqual([4002, "incompatible version"]);
});
