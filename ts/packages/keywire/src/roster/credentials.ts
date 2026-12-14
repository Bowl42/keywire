import type { Admission } from "./admission.ts";
import type { Record } from "./envelope.ts";
import { maxCredentials, maxOwnerDepth } from "./limits.ts";
import { higher } from "./order.ts";
import type { Ownership } from "./ownership.ts";

export function credentials(a: Admission, graph: Ownership): Uint8Array[] {
  const { depth, parents } = findParents(graph);
  const records = [a.record.envelope.slice()];
  let signer = a.record.signer;
  if (a.role === "owner" && signer === a.record.signing) return records;
  const d = depth.get(signer);
  if (d === undefined || d > maxOwnerDepth || (a.role === "owner" && d + 1 > maxOwnerDepth)) {
    return [];
  }
  for (;;) {
    const r = parents.get(signer);
    if (!r || records.length === maxCredentials) return [];
    records.push(r.envelope.slice());
    if (signer === graph.genesis!.signer) return records;
    signer = r.signer;
  }
}

// nameCredentials are the Network's name record and the chain that makes
// its signer an owner, up to the genesis owner (Go: State.NameCredentials).
export function nameCredentials(network: Record | undefined, graph: Ownership): Uint8Array[] {
  if (!network) return [];
  const { depth, parents } = findParents(graph);
  const d = depth.get(network.signer);
  if (d === undefined || d > maxOwnerDepth) return [];
  const records = [network.envelope.slice()];
  for (let signer = network.signer; ; ) {
    const p = parents.get(signer);
    if (!p || records.length === maxCredentials) return [];
    records.push(p.envelope.slice());
    if (signer === graph.genesis!.signer) return records;
    signer = p.signer;
  }
}

// Choose shortest chains first, then the highest grant at each depth;
// once the genesis owner is retired, its only grants are those pinned.
function findParents(graph: Ownership): {
  depth: Map<string, number>;
  parents: Map<string, Record>;
} {
  const depth = new Map<string, number>();
  const parents = new Map<string, Record>();
  if (!graph.genesis) return { depth, parents };
  const root = graph.genesis.signer;
  depth.set(root, 0);
  parents.set(root, graph.genesis);
  const queue = [root];
  for (let i = 0; i < queue.length; i++) {
    const signer = queue[i]!;
    for (const r of graph.adds.get(signer) ?? []) {
      if (
        !graph.active.has(r.signing) ||
        r.signing === root ||
        (signer === root && graph.retired && !graph.pinned.has(r.id))
      )
        continue;
      const d = depth.get(signer)! + 1;
      const old = depth.get(r.signing);
      if (old === undefined) {
        depth.set(r.signing, d);
        parents.set(r.signing, r);
        queue.push(r.signing);
      } else if (old === d && higher(r, parents.get(r.signing), false)) {
        parents.set(r.signing, r);
      }
    }
  }
  return { depth, parents };
}
