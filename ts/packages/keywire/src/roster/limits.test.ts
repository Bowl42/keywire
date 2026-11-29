import { create, toBinary } from "@bufbuild/protobuf";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, hexToBytes as h } from "@noble/hashes/utils.js";
import { expect, test } from "vitest";
import vectors from "../../../../../testdata/vectors/roster/envelopes.json";
import { RecordKind, RecordPayloadSchema } from "../gen/keywire/v1/roster_pb.ts";
import { maxBatch, maxMembers, maxOwners, maxRecords, maxRevokes } from "./limits.ts";
import { Roster } from "./state.ts";

const utf8 = new TextEncoder();
const network = h(vectors.network_id);
const now = vectors.now;
const genesis = h(vectors.cases.find((c) => c.name === "valid-owner_add")!.envelope);
const root = h(vectors.keys[0]!.seed);
const noise = (i: number) => sha256(utf8.encode(`noise:limit-${i}`));

function signed(kind: RecordKind, i: number, seed = root, subjectSeed = root): Uint8Array {
  const payload = toBinary(
    RecordPayloadSchema,
    create(RecordPayloadSchema, {
      kind,
      seq: BigInt(now + i + 2),
      subjectNoiseKey:
        kind === RecordKind.OWNER_ADD ? sha256(utf8.encode(`noise:owner-limit-${i}`)) : noise(i),
      ...(kind === RecordKind.OWNER_ADD && {
        subjectSigningKey: ed25519.getPublicKey(subjectSeed),
        nodeId: sha256(utf8.encode(`node:owner-limit-${i}`)).subarray(0, 16),
      }),
      ...(kind === RecordKind.MEMBER && { expiresMs: BigInt(now + 3_600_000) }),
      ...(kind !== RecordKind.REVOKE && { name: `limit-${i}` }),
    }),
  );
  const message = concatBytes(
    utf8.encode("keywire roster v1\x00"),
    Uint8Array.of(1),
    network,
    payload,
  );
  return concatBytes(
    Uint8Array.of(1),
    ed25519.getPublicKey(seed),
    ed25519.sign(message, seed),
    payload,
  );
}

function applyOK(s: Roster, envelopes: Uint8Array[]): void {
  for (let i = 0; i < envelopes.length; i += maxBatch) {
    const result = s.apply(envelopes.slice(i, i + maxBatch), now);
    expect(result.error).toBeUndefined();
    expect(result.results.every((r) => r.accepted)).toBe(true);
  }
}

function expectLimit(s: Roster, envelope: Uint8Array): void {
  const before = s.records();
  const digests = s.digests();
  const owners = s.owners();
  const members = s.members(now);
  expect(s.apply([genesis, envelope, envelope], now)).toEqual({
    error: "limit",
    changed: false,
    results: [
      { accepted: true, code: "", changed: false },
      { accepted: false, code: "limit", changed: false },
      { accepted: false, code: "limit", changed: false },
    ],
  });
  expect(s.records()).toEqual(before);
  expect(s.digests()).toEqual(digests);
  expect(s.owners()).toEqual(owners);
  expect(s.members(now)).toEqual(members);
}

test("bounds ever-owner count and rolls back excess owner grants", () => {
  const s = Roster.open(network, [genesis], now);
  const grants = Array.from({ length: maxOwners }, (_, i) =>
    signed(RecordKind.OWNER_ADD, i, root, sha256(utf8.encode(`owner-limit-${i}`))),
  );
  applyOK(s, grants.slice(0, -1));
  expect(s.owners()).toHaveLength(maxOwners);
  expectLimit(s, grants.at(-1)!);
});

test("bounds current members and rolls back excess member grants", { timeout: 30_000 }, () => {
  const s = Roster.open(network, [genesis], now);
  const members = Array.from({ length: maxMembers + 1 }, (_, i) => signed(RecordKind.MEMBER, i));
  applyOK(s, members.slice(0, -1));
  expect(s.members(now)).toHaveLength(maxMembers);
  expectLimit(s, members.at(-1)!);
});

test("bounds retained revocations even without members", { timeout: 30_000 }, () => {
  const s = Roster.open(network, [genesis], now);
  const revokes = Array.from({ length: maxRevokes + 1 }, (_, i) => signed(RecordKind.REVOKE, i));
  applyOK(s, revokes.slice(0, -1));
  expect(s.records()).toHaveLength(maxRevokes + 1);
  expectLimit(s, revokes.at(-1)!);
});

test("bounds retained records independently of admitted member count", { timeout: 30_000 }, () => {
  const s = Roster.open(network, [genesis], now);
  const seeds = [
    root,
    ...Array.from({ length: maxOwners - 1 }, (_, i) => sha256(utf8.encode(`record-owner-${i}`))),
  ];
  applyOK(
    s,
    seeds.slice(1).map((seed, i) => signed(RecordKind.OWNER_ADD, i, root, seed)),
  );
  const members = Array.from({ length: maxRecords - maxOwners }, (_, i) =>
    signed(RecordKind.MEMBER, i % 64, seeds[Math.floor(i / 64)]!),
  );
  applyOK(s, members);
  expect(s.records()).toHaveLength(maxRecords);
  expect(s.members(now)).toHaveLength(64);
  expectLimit(s, signed(RecordKind.MEMBER, 64));
});
