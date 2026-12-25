import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { RecordKind } from "../gen/keywire/v1/roster_pb.ts";
import { type Projection, rebuild } from "./admission.ts";
import { networkID, parse, type Record } from "./envelope.ts";
import { fail, RosterError } from "./errors.ts";
import {
  maxEnvelopeSize,
  maxMembers,
  maxOwners,
  maxRecords,
  maxRevokes,
  maxServiceRecords,
  maxServices,
  memberGrace,
  minEnvelopeSize,
} from "./limits.ts";
import { dropped, fresh } from "./order.ts";
import { discover } from "./ownership.ts";
import { retain } from "./retain.ts";
import type { ApplyResult } from "./types.ts";

export function merge(
  records: Record[],
  network: Uint8Array,
  envs: Uint8Array[],
  nowMs: number,
  domain?: string,
): { result: ApplyResult; next?: { records: Record[]; projection: Projection } } {
  const result: ApplyResult = {
    results: envs.map(() => ({ accepted: false, code: "", changed: false })),
    changed: false,
  };
  const existing = new Map(records.map((r) => [r.id, r]));
  const held = new Map(existing);
  const candidates = records.slice();
  const inputs: (Record | undefined)[] = new Array(envs.length);
  const duplicates = new Set<number>();
  // lapsed are the service records refused as expired: a node record they
  // came with is dropped with them, not refused, so that a stored roster
  // still loads.
  const lapsed: Record[] = [];
  for (const [i, env] of envs.entries()) {
    if (env.length >= minEnvelopeSize && env.length <= maxEnvelopeSize) {
      const r = held.get(bytesToHex(sha256(env)));
      if (r) {
        inputs[i] = r;
        duplicates.add(i);
        continue;
      }
    }
    let r: Record | undefined;
    try {
      r = parse(env, network, domain);
      semantic(r, network, nowMs, domain);
      inputs[i] = r;
      held.set(r.id, r);
      candidates.push(r);
    } catch (err) {
      if (!(err instanceof RosterError)) throw err;
      result.results[i]!.code = err.code;
      if (err.code === "expired" && r?.p.kind === RecordKind.SERVICE) lapsed.push(r);
    }
  }
  const graph = discover(candidates);
  const serving = new Set<string>();
  for (const r of [...candidates, ...lapsed]) {
    if (r.p.kind === RecordKind.SERVICE && graph.ever.has(r.signer)) serving.add(r.signing);
  }
  const accepted = new Map(existing);
  for (const [i, r] of inputs.entries()) {
    if (!r) continue;
    // All a service may sign in a roster is its own node record.
    const own = r.p.kind === RecordKind.NODE && serving.has(r.signer);
    if (!graph.ever.has(r.signer) && !own && !existing.has(r.id)) {
      result.results[i]!.code = "not_owner";
      continue;
    }
    result.results[i]!.accepted = true;
    accepted.set(r.id, r);
  }
  const retained = retain([...accepted.values()], graph, nowMs);
  const projection = rebuild(retained);
  let members = 0;
  let services = 0;
  for (const a of projection.admitted.values()) {
    if (a.role === "owner" || !fresh(a.expires, nowMs, memberGrace)) continue;
    if (a.role === "member") members++;
    else services++;
  }
  const revokes = retained.filter((r) => r.p.kind === RecordKind.REVOKE).length;
  const serviceRecords = retained.filter(
    (r) =>
      r.p.kind === RecordKind.SERVICE ||
      (r.p.kind === RecordKind.NODE && !projection.graph.ever.has(r.signer)),
  ).length;
  if (
    projection.graph.ever.size > maxOwners ||
    retained.length > maxRecords ||
    members > maxMembers ||
    services > maxServices ||
    serviceRecords > maxServiceRecords ||
    revokes > maxRevokes
  ) {
    for (const [i, r] of inputs.entries()) {
      if (r && result.results[i]!.accepted && !existing.has(r.id)) {
        result.results[i] = { accepted: false, code: "limit", changed: false };
      }
    }
    result.error = "limit";
    return { result };
  }
  result.changed =
    records.length !== retained.length || records.some((r, i) => r.id !== retained[i]!.id);
  const retainedIDs = new Set(retained.map((r) => r.id));
  for (const [i, r] of inputs.entries()) {
    if (r && result.results[i]!.accepted && !duplicates.has(i)) {
      result.results[i]!.changed = retainedIDs.has(r.id);
    }
  }
  return { result, next: { records: retained, projection } };
}

function semantic(r: Record, network: Uint8Array, nowMs: number, domain?: string): void {
  switch (r.p.kind) {
    case RecordKind.OWNER_ADD:
      if (
        r.signer === r.signing &&
        bytesToHex(networkID(r.p.subjectSigningKey, domain)) !== bytesToHex(network)
      ) {
        fail("genesis");
      }
      break;
    case RecordKind.OWNER_REMOVE:
      if (bytesToHex(networkID(r.p.subjectSigningKey, domain)) === bytesToHex(network))
        fail("genesis");
      break;
    case RecordKind.GENESIS_RETIRE:
      if (
        r.signer === r.signing ||
        bytesToHex(networkID(r.p.subjectSigningKey, domain)) !== bytesToHex(network)
      )
        fail("genesis");
      break;
  }
  if (dropped(r, nowMs)) fail("expired");
}
