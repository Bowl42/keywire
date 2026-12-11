import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { RecordKind } from "../gen/keywire/v1/roster_pb.ts";
import type { Record } from "./envelope.ts";
import { compare, higher } from "./order.ts";
import { discover, type Ownership } from "./ownership.ts";
import type { Owner, Role } from "./types.ts";

export interface Admission {
  role: Role;
  name: string;
  expires: number;
  record: Record;
}

export interface Projection {
  graph: Ownership;
  admitted: Map<string, Admission>;
  owners: Owner[];
  networkName: string | undefined;
  network: Record | undefined;
}

export function rebuild(records: Record[]): Projection {
  const graph = discover(records);
  const admitted = new Map<string, Admission>();
  const owners: Owner[] = [];
  const revoked = new Set<string>();
  const blocked = new Set<string>();
  const adds = new Map<string, Record>();
  const nodes = new Map<string, Record>();
  const members = new Map<string, Record>();
  let network: Record | undefined;
  const genesisKey = graph.genesis?.signer;
  for (const r of records) {
    if (r.p.kind === RecordKind.REVOKE && graph.ever.has(r.signer)) revoked.add(r.noise);
    // Keep genesis's self-signed owner-add (so its Noise key is blocked on
    // retirement) and its pinned owner-adds (so chains rooted at a retired
    // genesis keep standing while unpinned records from a compromised key
    // are ignored).
    if (
      r.p.kind === RecordKind.OWNER_ADD &&
      (graph.active.has(r.signer) ||
        (genesisKey !== undefined &&
          r.signer === genesisKey &&
          (r.id === graph.genesis!.id || graph.pinned?.has(r.id))))
    ) {
      if (higher(r, adds.get(r.signing), false)) adds.set(r.signing, r);
      continue;
    }
    if (!graph.active.has(r.signer)) continue;
    switch (r.p.kind) {
      case RecordKind.NODE:
        if (higher(r, nodes.get(r.signer), false)) nodes.set(r.signer, r);
        break;
      case RecordKind.MEMBER:
        if (higher(r, members.get(r.noise), true)) members.set(r.noise, r);
        break;
      case RecordKind.NETWORK:
        if (
          !network ||
          r.p.seq > network.p.seq ||
          (r.p.seq === network.p.seq && r.signer > network.signer)
        )
          network = r;
        break;
    }
  }
  for (const [key, r] of adds) {
    if (graph.removed.has(key)) blocked.add(r.noise);
  }
  for (const [noise, r] of members) {
    if (!revoked.has(noise) && !blocked.has(noise)) {
      admitted.set(noise, { role: "member", name: r.p.name, expires: r.p.expiresMs, record: r });
    }
  }
  const named = new Map<string, number>();
  const ownerAdds: Record[] = [];
  for (const key of [...graph.active].sort(compare)) {
    const r = adds.get(key);
    if (!r) continue;
    const node = nodes.get(key);
    owners.push({
      signingKey: hexToBytes(key),
      noiseKey: r.p.subjectNoiseKey.slice(),
      nodeId: r.p.nodeId.slice(),
      name: node?.p.name ?? r.p.name,
      meta: node?.p.meta.slice() ?? new Uint8Array(0),
      endpoints: node?.p.endpoints.slice() ?? [],
      relays: node?.p.relays.slice() ?? [],
      conflict: false,
    });
    ownerAdds.push(r);
    const id = bytesToHex(r.p.nodeId);
    named.set(id, (named.get(id) ?? 0) + 1);
  }
  for (const [i, owner] of owners.entries()) {
    const r = ownerAdds[i]!;
    owner.conflict = named.get(bytesToHex(owner.nodeId))! > 1;
    if (revoked.has(r.noise) || owner.conflict) {
      admitted.delete(r.noise);
      continue;
    }
    const a = admitted.get(r.noise);
    if (a?.role !== "owner" || higher(r, a.record, false)) {
      admitted.set(r.noise, { role: "owner", name: owner.name, expires: 0, record: r });
    }
  }
  return { graph, admitted, owners, networkName: network?.p.name, network };
}
