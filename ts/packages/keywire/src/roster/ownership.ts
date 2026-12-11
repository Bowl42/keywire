import { bytesToHex } from "@noble/hashes/utils.js";
import { RecordKind } from "../gen/keywire/v1/roster_pb.ts";
import type { Record } from "./envelope.ts";
import { compare, higher } from "./order.ts";

export interface Ownership {
  genesis?: Record;
  retire?: Record;
  pinned?: Set<string>;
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
  const everAll = new Set<string>();
  close(g, root, everAll);

  for (const r of records) {
    if (r.p.kind !== RecordKind.GENESIS_RETIRE || r.signer === root || !everAll.has(r.signer))
      continue;
    const pinned = new Set(r.p.acceptedOwnerAdds.map((b) => bytesToHex(b)));
    const reachable = new Set<string>();
    close(g, root, reachable, undefined, pinned);
    if (!reachable.has(r.signer)) continue;
    if (!g.retire || r.id < g.retire.id) {
      g.retire = r;
      g.pinned = pinned;
    }
  }

  close(g, root, g.ever, undefined, g.pinned);

  const removes: Record[] = [];
  const allRemoved = new Set<string>();
  if (g.retire) allRemoved.add(root);
  for (const r of records) {
    if (r.p.kind === RecordKind.OWNER_REMOVE && g.ever.has(r.signer)) {
      removes.push(r);
      allRemoved.add(r.signing);
    }
  }

  const allActive = new Set<string>();
  close(g, root, allActive, allRemoved, g.pinned);
  if (g.retire) allActive.delete(root);
  if (allActive.size > 0) {
    g.removed = allRemoved;
    g.active = allActive;
    return g;
  }

  removes.sort((a, b) => (a.p.seq !== b.p.seq ? a.p.seq - b.p.seq : compare(a.id, b.id)));
  let removed = new Set<string>();
  if (g.retire) removed.add(root);
  let active = new Set<string>();
  close(g, root, active, removed, g.pinned);
  if (g.retire) active.delete(root);
  for (const r of removes) {
    if (removed.has(r.signing)) continue;
    const candidate = new Set(removed);
    candidate.add(r.signing);
    const nextActive = new Set<string>();
    close(g, root, nextActive, candidate, g.pinned);
    if (g.retire) nextActive.delete(root);
    if (nextActive.size === 0) continue;
    removed = candidate;
    active = nextActive;
  }
  g.removed = removed;
  g.active = active;
  return g;
}

function close(
  g: Ownership,
  root: string,
  set: Set<string>,
  excluded = new Set<string>(),
  pinned?: Set<string>,
): void {
  const queue = [root];
  set.add(root);
  for (let i = 0; i < queue.length; i++) {
    const signer = queue[i]!;
    for (const r of g.adds.get(signer) ?? []) {
      if (signer === root && pinned && !pinned.has(r.id)) continue;
      if (set.has(r.signing) || excluded.has(r.signing)) continue;
      set.add(r.signing);
      queue.push(r.signing);
    }
  }
}
