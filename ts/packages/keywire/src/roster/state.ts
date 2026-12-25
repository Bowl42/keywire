import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { resolveDomain } from "../domain.ts";
import { RecordKind } from "../gen/keywire/v1/roster_pb.ts";
import { type Projection, rebuild } from "./admission.ts";
import { credentials, nameCredentials } from "./credentials.ts";
import { digests, serviceBucket, serviceDigests } from "./digest.ts";
import type { Record } from "./envelope.ts";
import { fail } from "./errors.ts";
import { maxBatch, maxRecords, maxRosterSize, memberGrace } from "./limits.ts";
import { merge } from "./merge.ts";
import { compare, fresh } from "./order.ts";
import { revocationSet } from "./revocations.ts";
import {
  checkProof,
  checkStatement,
  MAX_SIGNER_PROOF,
  type Signatory,
  type Statement,
  StatementError,
  statementSigner,
} from "./statement.ts";
import type { ApplyResult, Member, Owner, Role, Service, SignerDigest } from "./types.ts";

// Owns its envelopes and returns copies. Admission caches are rebuilt on apply.
// maxRosterWatchers bounds Roster.watch.
const maxRosterWatchers = 64;

export class Roster {
  private held: Record[] = [];
  private projection: Projection = rebuild([]);
  readonly #watchers = new Set<{ f: () => void }>();
  // While together runs, whether a change is still to be told of.
  #untold: { changed: boolean } | undefined;

  private constructor(
    private readonly network: Uint8Array,
    readonly domain: string,
  ) {}

  // Replays stored envelopes at nowMs in one merge bounded by storage limits.
  // Members and services past their retention are dropped; any other rejection
  // throws. More members or services than apply takes are none: a clock set
  // back since they were stored, or a version that counted them otherwise,
  // would leave the device without its roster.
  static open(
    networkId: Uint8Array,
    envelopes: Uint8Array[],
    nowMs: number,
    domain?: string,
  ): Roster {
    if (networkId.length !== 32) throw new Error("roster: bad network ID length");
    if (envelopes.length > maxRecords) fail("limit");
    let size = 0;
    for (const env of envelopes) {
      size += env.length;
      if (size > maxRosterSize) fail("limit");
    }
    const roster = new Roster(networkId.slice(), resolveDomain(domain));
    const { result, next } = merge([], roster.network, envelopes, nowMs, roster.domain, true);
    if (result.error) fail(result.error);
    for (const input of result.results) {
      if (input.code && input.code !== "expired") fail(input.code);
    }
    roster.held = next!.records;
    roster.projection = next!.projection;
    return roster;
  }

  apply(envelopes: Uint8Array[], nowMs: number): ApplyResult {
    return this.#merge(envelopes, nowMs, maxBatch);
  }

  // applyWhole is apply for as many envelopes as a roster holds: those of
  // one roster sync, which may fit only all together (Go: State.ApplyWhole).
  applyWhole(envelopes: Uint8Array[], nowMs: number): ApplyResult {
    return this.#merge(envelopes, nowMs, maxRecords);
  }

  #merge(envelopes: Uint8Array[], nowMs: number, limit: number): ApplyResult {
    if (envelopes.length > limit) return { results: [], changed: false, error: "limit" };
    const { result, next } = merge(this.held, this.network, envelopes, nowMs, this.domain);
    if (next) {
      this.held = next.records;
      this.projection = next.projection;
    }
    if (result.changed) this.#changed();
    return result;
  }

  #changed(): void {
    if (this.#untold) {
      this.#untold.changed = true;
      return;
    }
    for (const w of [...this.#watchers]) {
      try {
        w.f();
      } catch {
        // A watcher's failure is its own: the others are still told.
      }
    }
  }

  // together runs f, which applies several times, and tells the watchers
  // once after it if any changed the records, which it reports: none sees a
  // roster with an owner removed and its grants not carried over yet. Within
  // another together they are told after the outer one.
  together(f: () => void): boolean {
    const outer = this.#untold;
    const untold = { changed: false };
    this.#untold = untold;
    try {
      f();
    } finally {
      this.#untold = outer;
      if (untold.changed) this.#changed();
    }
    return untold.changed;
  }

  // watch calls f after each apply that changes the retained records,
  // until the returned function is called. At most 64 watch a roster at
  // once; one more throws RangeError. Each guest connection that pushes
  // the roster's revocations holds one while open (Go: Roster.Watch).
  watch(f: () => void): () => void {
    if (this.#watchers.size >= maxRosterWatchers)
      throw new RangeError("keywire: at most 64 watch a roster at once");
    const w = { f };
    this.#watchers.add(w);
    return () => this.#watchers.delete(w);
  }

  // revocations is the revocation set a Network guest pushes to the Node
  // it is a guest of: every owner-add from genesis, owner-remove,
  // genesis-retire (unless retires is false, for a Node that does not
  // state it reads them) and revoke, in the order spec/guest.md gives (Go:
  // State.Revocations).
  revocations(retires = true): Uint8Array[] {
    return revocationSet(this.held, this.projection.graph, retires);
  }

  // retired reports whether the genesis owner, the one whose key the
  // NetworkID was derived from, has been retired: its grants no longer
  // count here (spec/roster.md, Retirement; Go: Roster.Retired).
  retired(): boolean {
    return this.projection.graph.retired;
  }

  // orphaned reports whether the genesis owner has been retired and no
  // owner is left: the roster admits no one and cannot be repaired; the
  // devices need a new Network (Go: Roster.Orphaned).
  orphaned(): boolean {
    return this.projection.graph.retired && this.projection.graph.active.size === 0;
  }

  records(): Uint8Array[] {
    return this.held.map((r) => r.envelope.slice());
  }

  networkName(): string | undefined {
    return this.projection.networkName;
  }

  // services are the services that count at nowMs, by signing key, those in
  // conflict included (Go: Roster.Services).
  services(nowMs: number): Service[] {
    return this.projection.services
      .filter((v) => fresh(v.expiresMs, nowMs, memberGrace))
      .map((v) => ({
        ...v,
        signingKey: v.signingKey.slice(),
        noiseKey: v.noiseKey.slice(),
        nodeId: v.nodeId.slice(),
        meta: v.meta.slice(),
        endpoints: v.endpoints.slice(),
        relays: v.relays.slice(),
        relayIds: v.relayIds.map((id) => id.slice()),
        signer: v.signer.slice(),
      }));
  }

  // owners are the active owners, and never a service: who calls it takes
  // them for Nodes that may sign membership.
  owners(): Owner[] {
    return this.projection.owners.map((o) => ({
      ...o,
      signingKey: o.signingKey.slice(),
      noiseKey: o.noiseKey.slice(),
      meta: o.meta.slice(),
      endpoints: o.endpoints.slice(),
      relays: o.relays.slice(),
    }));
  }

  members(nowMs: number): Member[] {
    const members: Member[] = [];
    for (const [noise, a] of [...this.projection.admitted].sort(([a], [b]) => compare(a, b))) {
      if (a.role !== "member" || !fresh(a.expires, nowMs, memberGrace)) continue;
      members.push({
        noiseKey: hexToBytes(noise),
        name: a.name,
        meta: a.record.p.meta.slice(),
        expiresMs: a.expires,
        signer: hexToBytes(a.record.signer),
        ...(a.record.signing && { signingKey: hexToBytes(a.record.signing) }),
        ...(a.record.p.app && { app: a.record.p.app }),
      });
    }
    return members;
  }

  admitted(noiseKey: Uint8Array, nowMs: number): { role: Role; name: string } | undefined {
    const a = this.projection.admitted.get(bytesToHex(noiseKey));
    if (!a || (a.role !== "owner" && !fresh(a.expires, nowMs, memberGrace))) return undefined;
    return { role: a.role, name: a.name };
  }

  // app is the application the record admitting noiseKey at nowMs names;
  // undefined for none, for an owner and for a key not admitted (Go:
  // Roster.App).
  app(noiseKey: Uint8Array, nowMs: number): string | undefined {
    const admitted = this.admitted(noiseKey, nowMs);
    if (!admitted || admitted.role === "owner") return undefined;
    return this.projection.admitted.get(bytesToHex(noiseKey))!.record.p.app || undefined;
  }

  // ownerRank is the signing key of the owner noiseKey is admitted as, and
  // the rank of the owner-add that admits it: of two owner-adds of one
  // signing key, the one with the higher seq, then record id, is the
  // roster's (Go: State.OwnerRank).
  ownerRank(noiseKey: Uint8Array): { signing: string; seq: number; id: string } | undefined {
    const a = this.projection.admitted.get(bytesToHex(noiseKey));
    if (a?.role !== "owner") return undefined;
    return {
      signing: bytesToHex(a.record.p.subjectSigningKey),
      seq: a.record.p.seq,
      id: a.record.id,
    };
  }

  // node is the Node noiseKey is admitted as at nowMs, owner or service:
  // its signing key in hex, its nodeId, the rank of the record admitting
  // it, and when that expires, 0 for an owner (Go: State.Node).
  node(
    noiseKey: Uint8Array,
    nowMs: number,
  ):
    | {
        role: "owner" | "service";
        signing: string;
        nodeId: Uint8Array;
        seq: number;
        id: string;
        expiresMs: number;
      }
    | undefined {
    const role = this.admitted(noiseKey, nowMs)?.role;
    if (role !== "owner" && role !== "service") return undefined;
    const a = this.projection.admitted.get(bytesToHex(noiseKey))!;
    return {
      role,
      signing: bytesToHex(a.record.p.subjectSigningKey),
      nodeId: a.record.p.nodeId.slice(),
      seq: a.record.p.seq,
      id: a.record.id,
      expiresMs: a.expires,
    };
  }

  credentials(noiseKey: Uint8Array, nowMs: number): Uint8Array[] {
    if (!this.admitted(noiseKey, nowMs)) return [];
    return credentials(this.projection.admitted.get(bytesToHex(noiseKey))!, this.projection.graph);
  }

  // nameProof returns the records that, beside credentials(noiseKey),
  // prove the Network's name to one who knows none of the roster: at most
  // maxRecords, or none if the name needs more, or there is none (Go:
  // Roster.NameProof).
  nameProof(noiseKey: Uint8Array, maxRecords: number, nowMs = Date.now()): Uint8Array[] {
    const have = new Set(this.credentials(noiseKey, nowMs).map(bytesToHex));
    if (have.size === 0) return [];
    const out = nameCredentials(this.projection.network, this.projection.graph).filter(
      (r) => !have.has(bytesToHex(r)),
    );
    return out.length > maxRecords ? [] : out;
  }

  // verifyStatement verifies st as a statement of purpose, and returns the
  // device whose key signed it: an admitted owner, or an admitted member,
  // unexpired with no grace, whose highest record names the key. Another
  // purpose fails "purpose" before the signature is checked. It throws a
  // StatementError (Go: Roster.VerifyStatement).
  verifyStatement(st: Statement, purpose: string, nowMs: number): Signatory {
    checkStatement(st, this.network, purpose, this.domain);
    return statementSigner(this.projection.admitted, this.projection.graph, st.signer, nowMs);
  }

  // signerProof returns the records that let a party outside the Network
  // verify statements of signingKey offline: its device's credentials, at
  // most MAX_SIGNER_PROOF; none if the key stands for no device now.
  signerProof(signingKey: Uint8Array, nowMs: number): Uint8Array[] {
    let who: Signatory;
    try {
      who = statementSigner(this.projection.admitted, this.projection.graph, signingKey, nowMs);
    } catch {
      return [];
    }
    const records = this.credentials(who.noiseKey, nowMs);
    return records.length > MAX_SIGNER_PROOF ? [] : records;
  }

  revoked(noiseKey: Uint8Array): boolean {
    const noise = bytesToHex(noiseKey);
    return this.held.some(
      (r) =>
        r.p.kind === RecordKind.REVOKE &&
        r.noise === noise &&
        this.projection.graph.ever.has(r.signer),
    );
  }

  digests(): SignerDigest[] {
    return digests(this.held, this.projection.graph.ever);
  }

  // serviceDigests are the digests of the records services sign, 32 bytes
  // for each of 64 buckets, zero for an empty one (Go: State.ServiceDigests).
  serviceDigests(): Uint8Array<ArrayBuffer> {
    return serviceDigests(this.held, this.projection.graph.ever);
  }

  // serviceRecords are the records services signed whose bucket differs
  // from digests, another roster's serviceDigests.
  serviceRecords(digests: Uint8Array): Uint8Array[] {
    const own = this.serviceDigests();
    const differs = (bucket: number) => {
      for (let i = bucket * 32; i < (bucket + 1) * 32; i++) if (own[i] !== digests[i]) return true;
      return false;
    };
    return this.held
      .filter((r) => !this.projection.graph.ever.has(r.signer) && differs(serviceBucket(r.signer)))
      .map((r) => r.envelope.slice());
  }
}

// verifyStatementProof verifies st as a statement of purpose in network
// from proof alone, at the verifier's clock nowMs, which serves expiry
// only. A proof cannot show that no revocation exists. It throws a
// StatementError (Go: VerifyStatementProof).
export function verifyStatementProof(
  network: Uint8Array,
  st: Statement,
  purpose: string,
  proof: Uint8Array[],
  nowMs: number,
  domain?: string,
): Signatory {
  if (network.length !== 32) throw new RangeError("keywire: network id must be 32 bytes");
  checkStatement(st, network, purpose, domain);
  checkProof(proof);
  const roster = Roster.open(network, [], nowMs, domain);
  const result = roster.apply(proof, nowMs);
  if (result.error || result.results.some((r) => !r.accepted)) throw new StatementError("proof");
  return roster.verifyStatement(st, purpose, nowMs);
}
