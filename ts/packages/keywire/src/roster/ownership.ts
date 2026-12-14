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

  // Pick the lowest-id self-consistent GENESIS_RETIRE signed by a non-genesis
  // owner reachable through its own pinned genesis owner-adds, and not
  // unambiguously removed by other ever-owners within that pinned graph.
  // Root-signed OWNER_REMOVE records and unpinned genesis subtrees are
  // excluded so a compromised genesis key cannot invalidate a retirement.
  for (const r of records) {
    if (r.p.kind !== RecordKind.GENESIS_RETIRE || r.signer === root || !everAll.has(r.signer))
      continue;
    const pinned = new Set(r.p.acceptedOwnerAdds.map((b) => bytesToHex(b)));
    const everR = new Set<string>();
    close(g, root, everR, undefined, pinned);
    if (!everR.has(r.signer)) continue;
    const removedR = new Set<string>([root]);
    for (const rem of records) {
      if (rem.p.kind === RecordKind.OWNER_REMOVE && rem.signer !== root && everR.has(rem.signer)) {
        removedR.add(rem.signing);
      }
    }
    const activeR = new Set<string>();
    close(g, root, activeR, removedR, pinned);
    activeR.delete(root);
    if (activeR.size > 0 && !activeR.has(r.signer)) continue;
    if (!g.retire || r.id < g.retire.id) {
      g.retire = r;
      g.pinned = pinned;
    }
  }

  close(g, root, g.ever, undefined, g.pinned);

  // Once genesis is retired, OWNER_REMOVE records signed by genesis no longer
  // count (legitimate pre-retirement removals are re-signed by the retiring
  // owner), so a compromised genesis key cannot remove remaining owners.
  const removes: Record[] = [];
  const allRemoved = new Set<string>();
  if (g.retire) allRemoved.add(root);
  for (const r of records) {
    if (r.p.kind !== RecordKind.OWNER_REMOVE || !g.ever.has(r.signer)) continue;
    if (g.retire && r.signer === root) continue;
    removes.push(r);
    allRemoved.add(r.signing);
  }

  const allActive = new Set<string>();
  close(g, root, allActive, allRemoved, g.pinned);
  if (g.retire) allActive.delete(root);
  if (allActive.size > 0) {
    g.removed = allRemoved;
    g.active = allActive;
    return g;
  }

  // Applying every removal would leave no active owner (e.g. concurrent mutual
  // removal of the last owners after genesis retirement). Apply removals in
  // deterministic (signer depth from genesis, record id) order — never
  // attacker-controlled seq — skipping removals by already-removed signers or
  // any removal that would empty the active set.
  const signerDepth = depths(g, root);
  removes.sort((a, b) => {
    const da = signerDepth.get(a.signer) ?? 0;
    const db = signerDepth.get(b.signer) ?? 0;
    return da !== db ? da - db : compare(a.id, b.id);
  });
  let removed = new Set<string>();
  if (g.retire) removed.add(root);
  let active = new Set<string>();
  close(g, root, active, removed, g.pinned);
  if (g.retire) active.delete(root);
  for (const r of removes) {
    if (removed.has(r.signer) || removed.has(r.signing)) continue;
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

function depths(g: Ownership, root: string): Map<string, number> {
  const depth = new Map<string, number>([[root, 0]]);
  const queue = [root];
  for (let i = 0; i < queue.length; i++) {
    const signer = queue[i]!;
    for (const r of g.adds.get(signer) ?? []) {
      if (signer === root && g.pinned && !g.pinned.has(r.id)) continue;
      if (!depth.has(r.signing)) {
        depth.set(r.signing, depth.get(signer)! + 1);
        queue.push(r.signing);
      }
    }
  }
  return depth;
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
