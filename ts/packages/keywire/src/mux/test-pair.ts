import type { Bytes } from "../noise/crypto.ts";
import { SessionClosed } from "./errors.ts";
import { type Records, Session, type SessionConfig } from "./session.ts";

const config: SessionConfig = {
  dialer: false,
  maxStreams: 8,
  acceptBacklog: 4,
  keepAliveMs: 3_600_000,
  timeoutMs: 3_600_000,
  stallTimeoutMs: 3_600_000,
};

class Link implements Records {
  peer!: Session;
  // bytes counts what was written; log keeps it, while it is under 16 MiB.
  bytes = 0;
  #log: Bytes[] = [];
  get log(): Uint8Array {
    const out = new Uint8Array(this.#log.reduce((n, r) => n + r.length, 0));
    let off = 0;
    for (const r of this.#log) {
      out.set(r, off);
      off += r.length;
    }
    return out;
  }
  write(record: Bytes): void {
    this.bytes += record.length;
    if (this.bytes < 16 << 20) this.#log.push(record.slice());
    const copy = record.slice();
    queueMicrotask(() => this.peer.receive(copy));
  }
  close(): void {
    this.peer.fail(new SessionClosed("peer closed"));
  }
}

// testPair connects two sessions; the second takes peerOptions besides
// options.
export function testPair(
  options: Partial<SessionConfig> = {},
  peerOptions: Partial<SessionConfig> = {},
): [Session, Session] {
  return testLinks(options, peerOptions).sessions;
}

export function testLinks(
  options: Partial<SessionConfig> = {},
  peerOptions: Partial<SessionConfig> = {},
): { sessions: [Session, Session]; links: [Link, Link] } {
  const a = new Link();
  const b = new Link();
  const sa = new Session(a, { ...config, ...options, dialer: true });
  const sb = new Session(b, { ...config, ...options, ...peerOptions });
  a.peer = sb;
  b.peer = sa;
  return { sessions: [sa, sb], links: [a, b] };
}
