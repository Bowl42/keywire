import { RecordKind } from "../gen/keywire/v1/roster_pb.ts";
import type { Record } from "./envelope.ts";
import { revokeRetention } from "./limits.ts";
import { compare, fresh, higher, tooOld } from "./order.ts";
import type { Ownership } from "./ownership.ts";

export function retain(records: Record[], g: Ownership, nowMs: number): Record[] {
  const best = new Map<string, Record>();
  const root = g.genesis?.signer;
  for (const r of records) {
    const kind = r.p.kind;
    if (!g.ever.has(r.signer)) continue;
    if (
      g.removed.has(r.signer) &&
      (kind === RecordKind.MEMBER ||
        kind === RecordKind.NODE ||
        kind === RecordKind.NETWORK ||
        (kind === RecordKind.GENESIS_RETIRE && r !== g.retire))
    )
      continue;
    // Drop unpinned owner-adds and owner-removes signed by a retired genesis
    // key so a compromised genesis key cannot fill the roster or remove
    // remaining owners.
    if (g.retire && r.signer === root) {
      if (kind === RecordKind.OWNER_ADD && r.id !== g.genesis!.id && !g.pinned?.has(r.id)) continue;
      if (kind === RecordKind.OWNER_REMOVE) continue;
    }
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
      case RecordKind.GENESIS_RETIRE:
        // Key by signer (bounded by maxOwners) so an invalid retire from
        // another signer cannot evict a valid retire record.
        signer = r.signer;
        break;
    }
    const key = `${kind}:${subject}:${signer}`;
    const old = best.get(key);
    const lowest =
      kind === RecordKind.REVOKE ||
      kind === RecordKind.OWNER_REMOVE ||
      kind === RecordKind.GENESIS_RETIRE;
    if (!old || (lowest ? r.id < old.id : higher(r, old, kind === RecordKind.MEMBER))) {
      best.set(key, r);
    }
  }
  const subjects = new Set<string>();
  for (const r of best.values()) {
    if (r.p.kind === RecordKind.MEMBER || r.p.kind === RecordKind.OWNER_ADD) subjects.add(r.noise);
  }
  const retained: Record[] = [];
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
