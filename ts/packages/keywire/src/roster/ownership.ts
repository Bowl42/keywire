import { RecordKind } from "../gen/keywire/v1/roster_pb.ts";
import type { Record } from "./envelope.ts";
import { higher } from "./order.ts";

export interface Ownership {
  genesis?: Record;
  ever: Set<string>;
  removed: Set<string>;
  active: Set<string>;
  adds: Map<string, Record[]>;
}

export function discover(records: Record[]): Ownership {
  const g: Ownership = {
    ever: new Set(),
    removed: new Set(),
    active: new Set(),
    adds: new Map(),
  };
  for (const r of records) {
    if (r.p.kind !== RecordKind.OWNER_ADD) continue;
    const adds = g.adds.get(r.signer) ?? [];
    adds.push(r);
    g.adds.set(r.signer, adds);
    if (r.signer === r.signing && higher(r, g.genesis, false)) g.genesis = r;
  }
  if (!g.genesis) return g;
  const root = g.genesis.signer;
  close(g, root, g.ever);
  for (const r of records) {
    if (r.p.kind === RecordKind.OWNER_REMOVE && g.ever.has(r.signer)) g.removed.add(r.signing);
  }
  close(g, root, g.active, g.removed);
  if (g.removed.has(root)) g.active.delete(root);
  return g;
}

function close(g: Ownership, root: string, set: Set<string>, excluded = new Set<string>()): void {
  const queue = [root];
  set.add(root);
  for (let i = 0; i < queue.length; i++) {
    for (const r of g.adds.get(queue[i]!) ?? []) {
      if (set.has(r.signing) || excluded.has(r.signing)) continue;
      set.add(r.signing);
      queue.push(r.signing);
    }
  }
}
