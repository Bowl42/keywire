import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { RecordKind } from "../gen/keywire/v1/roster_pb.ts";
import type { Record } from "./envelope.ts";
import { compare, higher } from "./order.ts";
import { discover, type Ownership } from "./ownership.ts";
import type { Owner, Role, Service } from "./types.ts";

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
  services: Service[];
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
  const serving = new Map<string, Record>();
  let network: Record | undefined;
  for (const r of records) {
    // A node record speaks for its signer alone, and counts once that is
    // an active owner or an admitted service.
    if (r.p.kind === RecordKind.NODE) {
      if (higher(r, nodes.get(r.signer), false)) nodes.set(r.signer, r);
      continue;
    }
    if (r.p.kind === RecordKind.REVOKE && graph.ever.has(r.signer)) revoked.add(r.noise);
    if (
      r.p.kind === RecordKind.OWNER_ADD &&
      graph.ever.has(r.signer) &&
      graph.removed.has(r.signing)
    )
      blocked.add(r.noise);
    if (
      !graph.active.has(r.signer) &&
      !(r.p.kind === RecordKind.OWNER_ADD && graph.pinned.has(r.id))
    )
      continue;
    switch (r.p.kind) {
      case RecordKind.OWNER_ADD:
        if (higher(r, adds.get(r.signing), false)) adds.set(r.signing, r);
        break;
      case RecordKind.SERVICE:
        if (!graph.ever.has(r.signing) && higher(r, serving.get(r.signing), false))
          serving.set(r.signing, r);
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
  const taken = new Set([...revoked, ...blocked, ...ownerAdds.map((r) => r.noise)]);
  const services = admitServices(serving, nodes, taken, named, admitted);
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
  return { graph, admitted, owners, services, networkName: network?.p.name, network };
}

// admitServices admits the services of records, the highest of each signing
// key, but for a Noise key in taken (revoked, or an owner's) and a NodeID
// owners has. It runs after the members, whose place a service takes.
function admitServices(
  records: Map<string, Record>,
  nodes: Map<string, Record>,
  taken: Set<string>,
  owners: Map<string, number>,
  admitted: Map<string, Admission>,
): Service[] {
  const holders = new Map<string, Record>();
  for (const r of records.values()) {
    if (!taken.has(r.noise) && higher(r, holders.get(r.noise), false)) holders.set(r.noise, r);
  }
  const named = new Map<string, number>();
  for (const r of holders.values()) {
    const id = bytesToHex(r.p.nodeId);
    named.set(id, (named.get(id) ?? 0) + 1);
  }
  const services: Service[] = [];
  for (const [noise, r] of [...holders].sort(([, a], [, b]) => compare(a.signing, b.signing))) {
    const node = nodes.get(r.signing);
    const id = bytesToHex(r.p.nodeId);
    const name = node?.p.name ?? r.p.name;
    const conflict = owners.has(id) || named.get(id)! > 1;
    services.push({
      signingKey: hexToBytes(r.signing),
      noiseKey: hexToBytes(noise),
      nodeId: r.p.nodeId,
      app: r.p.app,
      name,
      meta: node?.p.meta ?? r.p.meta,
      endpoints: node?.p.endpoints ?? [],
      relays: node?.p.relays ?? [],
      relayIds: node?.p.relayIds ?? [],
      expiresMs: r.p.expiresMs,
      signer: hexToBytes(r.signer),
      conflict,
    });
    if (conflict) admitted.delete(noise);
    else admitted.set(noise, { role: "service", name, expires: r.p.expiresMs, record: r });
  }
  return services;
}
