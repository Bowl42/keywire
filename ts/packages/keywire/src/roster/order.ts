import { RecordKind } from "../gen/keywire/v1/roster_pb.ts";
import type { Record } from "./envelope.ts";
import { maxServiceLifetime, memberRetention } from "./limits.ts";

export function compare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function higher(a: Record, b: Record | undefined, expiry: boolean): boolean {
  if (!b) return true;
  if (expiry && a.p.expiresMs !== b.p.expiresMs) return a.p.expiresMs > b.p.expiresMs;
  if (a.p.seq !== b.p.seq) return a.p.seq > b.p.seq;
  return a.id > b.id;
}

export function fresh(expires: number, nowMs: number, grace: number): boolean {
  const cutoff = Math.floor(nowMs - grace);
  return cutoff < 0 || expires > cutoff;
}

// dropped reports whether retention lets r go: a member memberRetention
// after it expires, a service that long after the latest it could, going by
// its seq. The highest record of a service, which alone counts, so stays
// until every lower one has expired, and none takes its place, however soon
// it expires itself.
export function dropped(r: Record, nowMs: number): boolean {
  if (r.p.kind === RecordKind.MEMBER) return tooOld(r.p.expiresMs, nowMs);
  return r.p.kind === RecordKind.SERVICE && tooOld(r.p.seq + maxServiceLifetime, nowMs);
}

export function tooOld(expires: number, nowMs: number): boolean {
  const cutoff = Math.floor(nowMs - memberRetention);
  return cutoff > 0 && expires < cutoff;
}
