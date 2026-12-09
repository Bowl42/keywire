import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { defaultLimits, limitsOf } from "../conn.ts";
import type { Bytes } from "../noise/crypto.ts";
import { relayLimits } from "../relay-server/config.ts";
import { SessionClosed } from "./errors.ts";
import { type Records, Session, type SessionConfig } from "./session.ts";

// GatedLink delivers records to its peer, except while the path is down:
// they then wait, as in a socket's buffers, and nothing arrives.
class GatedLink implements Records {
  peer!: Session;
  down = false;
  #held: Bytes[] = [];
  write(record: Bytes): void {
    const copy = record.slice();
    if (this.down) this.#held.push(copy);
    else queueMicrotask(() => this.peer.receive(copy));
  }
  up(): void {
    this.down = false;
    for (const r of this.#held.splice(0)) queueMicrotask(() => this.peer.receive(r));
  }
  close(): void {
    this.peer.fail(new SessionClosed("peer closed"));
  }
}

// Go's default timings, with a kept bound short enough to pass in a test.
const config: SessionConfig = {
  dialer: false,
  maxStreams: 8,
  acceptBacklog: 4,
  keepAliveMs: 15_000,
  timeoutMs: 45_000,
  keptTimeoutMs: 600_000,
  stallTimeoutMs: 30_000,
};

let a: Session;
let b: Session;
let links: [GatedLink, GatedLink];
let overdue: number;
const setDown = (down: boolean) => {
  for (const l of links) {
    if (down) l.down = true;
    else l.up();
  }
};

beforeEach(() => {
  vi.useFakeTimers();
  overdue = 0;
  links = [new GatedLink(), new GatedLink()];
  a = new Session(links[0], { ...config, dialer: true, onOverdue: () => overdue++ });
  b = new Session(links[1], config);
  links[0].peer = b;
  links[1].peer = a;
});
afterEach(() => {
  a.close();
  b.close();
  vi.useRealTimers();
});

async function pair(keep: boolean) {
  const sa = a.openStream();
  await sa.write(new TextEncoder().encode("hello"));
  const sb = await b.acceptStream();
  expect(new TextDecoder().decode((await sb.read())!)).toBe("hello");
  if (keep) {
    sa.keep();
    sb.keep();
  }
  return [sa, sb] as const;
}

it("defaults a kept connection's idle timeout to 60 min", () => {
  expect(defaultLimits.keptIdleTimeoutMs).toBe(3_600_000);
  expect(limitsOf({ limits: { ...defaultLimits, keptIdleTimeoutMs: 0 } }).keptIdleTimeoutMs).toBe(
    3_600_000,
  );
  expect(() =>
    limitsOf({ limits: { ...defaultLimits, idleTimeoutMs: 45_000, keptIdleTimeoutMs: 30_000 } }),
  ).toThrow("keptIdleTimeoutMs");
  const keypair = { publicKey: new Uint8Array(32) } as Parameters<typeof relayLimits>[0]["keypair"];
  expect(relayLimits({ keypair }).keptIdleTimeoutMs).toBe(3_600_000);
  expect(() => relayLimits({ keypair, keptIdleTimeoutMs: 1000 })).toThrow("at least 45 s");
});

it("keeps a session carrying a kept stream through a long silence", async () => {
  const [sa, sb] = await pair(true);
  setDown(true);
  // Written while the path is silent, it waits to be sent.
  await sa.write(new TextEncoder().encode("answer"));
  await vi.advanceTimersByTimeAsync(5 * 60_000);
  expect(a.err).toBeUndefined();
  expect(b.err).toBeUndefined();
  expect(a.overdue()).toBe(true);
  expect(overdue).toBe(1);
  setDown(false);
  expect(new TextDecoder().decode((await sb.read())!)).toBe("answer");
  await vi.advanceTimersByTimeAsync(config.keepAliveMs);
  expect(a.overdue()).toBe(false);
  // Silent past keptTimeoutMs, it ends.
  setDown(true);
  await vi.advanceTimersByTimeAsync(config.keptTimeoutMs! - config.keepAliveMs);
  expect(a.err).toBeUndefined();
  expect(overdue).toBe(2);
  await vi.advanceTimersByTimeAsync(2 * config.keepAliveMs);
  expect(a.err?.message).toContain("peer timed out");
});

it("still ends a session carrying nothing kept at its idle timeout", async () => {
  await pair(false);
  setDown(true);
  await vi.advanceTimersByTimeAsync(config.timeoutMs - 1000);
  expect(a.err).toBeUndefined();
  // The next keepalive past the timeout ends it.
  await vi.advanceTimersByTimeAsync(config.keepAliveMs + 1000);
  expect(a.err?.message).toContain("peer timed out");
  expect(overdue).toBe(0);
});

it("ends a kept session once its kept streams end", async () => {
  const [sa] = await pair(true);
  setDown(true);
  await vi.advanceTimersByTimeAsync(5 * 60_000);
  expect(a.err).toBeUndefined();
  sa.reset(0);
  await vi.advanceTimersByTimeAsync(config.keepAliveMs);
  expect(a.err?.message).toContain("peer timed out");
});

it("ends a kept session at once when its transport fails", async () => {
  await pair(true);
  setDown(true);
  links[1].close();
  expect(a.err?.message).toContain("peer closed");
});

it("does not stall a kept session while its peer is silent", async () => {
  const [sa] = await pair(true);
  setDown(true);
  // More than the connection window: the writer waits for credit.
  const big = new Uint8Array(1 << 20);
  const writes = [0, 1, 2, 3, 4].map(() => a.openStream());
  for (const st of writes) st.keep();
  const pending = [sa, ...writes].map((st) => st.write(big).catch(() => {}));
  await vi.advanceTimersByTimeAsync(5 * 60_000);
  expect(a.err).toBeUndefined();
  a.close();
  await Promise.all(pending);
});
