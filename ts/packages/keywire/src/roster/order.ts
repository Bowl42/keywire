import type { Record } from "./envelope.ts";
import { memberRetention } from "./limits.ts";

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

export function tooOld(expires: number, nowMs: number): boolean {
  const cutoff = Math.floor(nowMs - memberRetention);
  return cutoff > 0 && expires < cutoff;
}
