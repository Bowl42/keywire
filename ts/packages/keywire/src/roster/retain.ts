import { RecordKind } from "../gen/keywire/v1/roster_pb.ts";
import type { Record } from "./envelope.ts";
import { revokeRetention } from "./limits.ts";
import { compare, fresh, higher, tooOld } from "./order.ts";

export function retain(records: Record[], removed: Set<string>, nowMs: number): Record[] {
  const best = new Map<string, Record>();
  // Of each signer's genesis-retires the two lowest ids are kept: one
  // stands for the signer's pins, two for its having signed more than
  // one, whatever else arrives.
  const retires = new Map<string, Record[]>();
  for (const r of records) {
    const kind = r.p.kind;
    if (kind === RecordKind.GENESIS_RETIRE) {
      const pair = retires.get(r.signer) ?? [];
      if (!pair.some((x) => x.id === r.id)) {
        pair.push(r);
        pair.sort((a, b) => compare(a.id, b.id));
        if (pair.length > 2) pair.pop();
      }
      retires.set(r.signer, pair);
      continue;
    }
    if (
      removed.has(r.signer) &&
      (kind === RecordKind.MEMBER || kind === RecordKind.NODE || kind === RecordKind.NETWORK)
    )
      continue;
    if (kind === RecordKind.MEMBER && tooOld(r.p.expiresMs, nowMs)) continue;
    let subject = "";
    let signer = "";
    switch (kind) {
      case RecordKind.MEMBER:
      case RecordKind.OWNER_ADD:
        signer = r.signer;
        subject = kind === RecordKind.MEMBER ? r.noise : r.signing;
        break;
      case RecordKind.NODE:
      case RecordKind.NETWORK:
        signer = r.signer;
        break;
      case RecordKind.REVOKE:
        subject = r.noise;
        break;
      case RecordKind.OWNER_REMOVE:
        subject = r.signing;
        break;
    }
    const key = `${kind}:${subject}:${signer}`;
    const old = best.get(key);
    const lowest = kind === RecordKind.REVOKE || kind === RecordKind.OWNER_REMOVE;
    if (!old || (lowest ? r.id < old.id : higher(r, old, kind === RecordKind.MEMBER))) {
      best.set(key, r);
    }
  }
  const subjects = new Set<string>();
  for (const r of best.values()) {
    if (r.p.kind === RecordKind.MEMBER || r.p.kind === RecordKind.OWNER_ADD) subjects.add(r.noise);
  }
  const retained: Record[] = [...retires.values()].flat();
  for (const r of best.values()) {
    if (
      r.p.kind === RecordKind.REVOKE &&
      !fresh(r.p.seq, nowMs, revokeRetention) &&
      !subjects.has(r.noise)
    ) {
      continue;
    }
    retained.push(r);
  }
  return retained.sort((a, b) => compare(a.id, b.id));
}
