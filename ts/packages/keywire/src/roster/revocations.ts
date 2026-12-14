import { RecordKind } from "../gen/keywire/v1/roster_pb.ts";
import type { Record } from "./envelope.ts";
import { maxOwners, version2 } from "./limits.ts";
import type { Ownership } from "./ownership.ts";

// revocationKind reports whether a guest roster holds records of kind k:
// revokes, owner-adds, owner-removes and genesis-retire (spec/guest.md).
export function revocationKind(k: RecordKind): boolean {
  return (
    k === RecordKind.REVOKE ||
    k === RecordKind.OWNER_ADD ||
    k === RecordKind.OWNER_REMOVE ||
    k === RecordKind.GENESIS_RETIRE
  );
}

// revocationSet is the revocation set a Network guest pushes: every held
// owner-add, by ascending depth of its signer from the genesis signer over
// ever-owners, then every owner-remove and genesis-retire, then every revoke,
// each group by record id (Go: State.Revocations). held is sorted by id.
// When includeV2 is false, version 2 envelopes are excluded for v1 hosts.
export function revocationSet(held: Record[], graph: Ownership, includeV2 = true): Uint8Array[] {
  const depth = new Map<string, number>();
  if (graph.genesis) {
    const queue = [graph.genesis.signer];
    depth.set(graph.genesis.signer, 0);
    for (let i = 0; i < queue.length; i++) {
      for (const r of graph.adds.get(queue[i]!) ?? []) {
        if (!depth.has(r.signing)) {
          depth.set(r.signing, depth.get(queue[i]!)! + 1);
          queue.push(r.signing);
        }
      }
    }
  }
  const rank = (r: Record) => {
    if (r.p.kind === RecordKind.OWNER_ADD) return depth.get(r.signer) ?? maxOwners;
    return r.p.kind === RecordKind.OWNER_REMOVE || r.p.kind === RecordKind.GENESIS_RETIRE
      ? maxOwners + 1
      : maxOwners + 2;
  };
  // Array.prototype.sort is stable: id order holds within a rank.
  return held
    .filter((r) => revocationKind(r.p.kind) && (includeV2 || r.envelope[0] !== version2))
    .sort((a, b) => rank(a) - rank(b))
    .map((r) => r.envelope.slice());
}
