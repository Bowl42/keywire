import { bytesToHex } from "@noble/hashes/utils.js";
import { RecordKind } from "../gen/keywire/v1/roster_pb.ts";
import type { Record } from "./envelope.ts";
import { higher } from "./order.ts";

export interface Ownership {
  genesis?: Record;
  ever: Set<string>;
  removed: Set<string>;
  active: Set<string>;
  adds: Map<string, Record[]>;
  // retired means an owner other than the genesis signed a genesis-retire:
  // the genesis signer is removed and only the owner-adds in pinned count
  // of those it signed.
  retired: boolean;
  // roots are the subjects of pinned, from which active is the closure
  // once retired.
  roots: string[];
  // pinned holds the ids of the genesis-signed owner-adds that count once
  // retired.
  pinned: Set<string>;
}

// discover computes ownership over any set of records, retained or not:
// each step reads only what retention keeps whole, so a merge and the
// state it leaves agree (Go: discover).
export function discover(records: Record[]): Ownership {
  const g: Ownership = {
    ever: new Set(),
    removed: new Set(),
    active: new Set(),
    adds: new Map(),
    retired: false,
    roots: [],
    pinned: new Set(),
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
  close(g, [root], g.ever);
  for (const r of records) {
    if (r.p.kind === RecordKind.OWNER_REMOVE && g.ever.has(r.signer)) g.removed.add(r.signing);
  }
  const retires = retiresOf(g, records, root);
  if (retires.size === 0) {
    close(g, [root], g.active, g.removed);
    return g;
  }
  g.retired = true;
  g.removed.add(root);
  // The highest genesis-signed owner-add of each subject is the one a pin
  // must name; a higher one, as a stolen genesis key can sign, leaves the
  // subject without a root rather than in its place.
  const top = new Map<string, Record>();
  for (const r of g.adds.get(root) ?? []) {
    if (r.signing !== root && higher(r, top.get(r.signing), false)) top.set(r.signing, r);
  }
  for (const [subject, r] of top) {
    if ([...retires.values()].every((pins) => pins?.has(r.id))) {
      g.pinned.add(r.id);
      g.roots.push(subject);
    }
  }
  close(g, g.roots, g.active, g.removed);
  return g;
}

// retiresOf are the pins each signer of a genesis-retire holds to: the
// pins of its one genesis-retire, or none (undefined) for a signer that
// signed two or more, which cannot be told apart.
function retiresOf(
  g: Ownership,
  records: Record[],
  root: string,
): Map<string, Set<string> | undefined> {
  const out = new Map<string, Set<string> | undefined>();
  const first = new Map<string, string>();
  for (const r of records) {
    if (
      r.p.kind !== RecordKind.GENESIS_RETIRE ||
      !g.ever.has(r.signer) ||
      r.signer === root ||
      r.signing !== root
    )
      continue;
    const id = first.get(r.signer);
    if (id === undefined) {
      first.set(r.signer, r.id);
      out.set(r.signer, new Set(r.p.pinnedOwnerAdds.map((pin) => bytesToHex(pin))));
    } else if (id !== r.id) {
      out.set(r.signer, undefined);
    }
  }
  return out;
}

// counts reports whether owner-add r counts toward owners: signed by an
// active owner, or a genesis-signed one a retirement pinned.
export function counts(g: Ownership, r: Record): boolean {
  return g.active.has(r.signer) || g.pinned.has(r.id);
}

// close adds to set the roots not excluded and every key reachable from
// them over owner-adds, entering no excluded key. Before retirement the
// one root is the genesis signer, which no owner-remove can name.
export function close(
  g: Ownership,
  roots: string[],
  set: Set<string>,
  excluded = new Set<string>(),
): void {
  const queue: string[] = [];
  for (const root of roots) {
    if (set.has(root) || excluded.has(root)) continue;
    set.add(root);
    queue.push(root);
  }
  for (let i = 0; i < queue.length; i++) {
    for (const r of g.adds.get(queue[i]!) ?? []) {
      if (set.has(r.signing) || excluded.has(r.signing)) continue;
      set.add(r.signing);
      queue.push(r.signing);
    }
  }
}
