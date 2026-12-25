import { ed25519 } from "@noble/curves/ed25519.js";
import { hexToBytes as h } from "@noble/hashes/utils.js";
import { expect, test, vi } from "vitest";
import vectors from "../../../../../testdata/vectors/roster/merge.json";
import { RecordKind } from "../gen/keywire/v1/roster_pb.ts";
import { bytes, now, record } from "../guest/test-fixture.ts";
import { networkID } from "../roster/envelope.ts";
import { maxBatch, maxMembers, maxServiceRecords, maxServices } from "../roster/limits.ts";
import { Roster } from "../roster/state.ts";
import { applyRecords } from "./apply.ts";

const seeds = [bytes(1), bytes(2)] as const;
const network = networkID(ed25519.getPublicKey(seeds[0])).slice();
const owner = (n: 0 | 1) =>
  record(network, seeds[0], {
    kind: RecordKind.OWNER_ADD,
    subjectSigningKey: ed25519.getPublicKey(seeds[n]),
    subjectNoiseKey: bytes(20 + n),
    nodeId: bytes(30 + n, 16),
    name: "Node",
  });
const id = (kind: number, i: number, length = 32) => {
  const b = bytes(1, length);
  b.set([kind, i >> 8, i & 255]);
  return b;
};
const member = (seed: Uint8Array, i: number, seq = now) =>
  record(network, seed, {
    kind: RecordKind.MEMBER,
    seq: BigInt(seq),
    subjectNoiseKey: id(40, i),
    expiresMs: BigInt(now + 60_000),
    name: "Phone",
  });

test("takes a member that comes long before the owner-adds of its signer's chain", () => {
  const scenario = vectors.scenarios.find((s) => s.name === "three-deep-owner-chain")!;
  const [root, ownerB, ownerC, ownerD, member] = scenario.steps[0]!.apply.map(h);
  const network = h(vectors.network_id);
  const now = scenario.steps[0]!.now;
  const source = Roster.open(network, [root!, ownerB!, ownerC!, ownerD!, member!], now);
  const target = Roster.open(network, [], now);
  const told = vi.fn();
  target.watch(told);
  const records = [
    ...Array.from({ length: maxBatch }, () => member!),
    ...Array.from({ length: maxBatch }, () => ownerD!),
    root!,
    ownerB!,
    ownerC!,
  ];
  expect(applyRecords(target, records, now)).toBe(true);
  expect(target.records()).toEqual(source.records());
  expect(applyRecords(target, records, now)).toBe(false);
  expect(told).toHaveBeenCalledOnce();
});

test("takes the batches that fit where all records together pass a limit", () => {
  const target = Roster.open(network, [], now);
  const revoke = record(network, seeds[1], {
    kind: RecordKind.REVOKE,
    subjectNoiseKey: bytes(50),
  });
  const members = Array.from({ length: maxMembers + 1 }, (_, i) => member(seeds[0], i));
  const rest = Array.from({ length: maxBatch - members.length }, () => members[0]!);
  expect(applyRecords(target, [...members, ...rest, revoke, owner(1), owner(0)], now)).toBe(true);
  expect(target.owners()).toHaveLength(2);
  expect(target.members(now)).toEqual([]);
  expect(target.revoked(bytes(50))).toBe(true);
});

const service = (i: number) =>
  record(network, seeds[1], {
    kind: RecordKind.SERVICE,
    subjectSigningKey: ed25519.getPublicKey(id(44, i)),
    // One Noise key for them all: none but the highest is admitted.
    subjectNoiseKey: bytes(45),
    nodeId: id(43, i, 16),
    expiresMs: BigInt(now + 60_000),
    name: "Files",
    app: "example.files",
  });
const added = (i: number) =>
  record(network, seeds[1], {
    kind: RecordKind.OWNER_ADD,
    subjectSigningKey: ed25519.getPublicKey(id(47, i)),
    subjectNoiseKey: id(48, i),
    nodeId: id(49, i, 16),
    name: "Node",
  });

test.each([
  ["services", service, maxServiceRecords],
  ["owners", added, 20],
] as const)(
  "takes a revoke and an owner-remove among %s past a limit",
  (_, flood, held) => {
    const full = Array.from({ length: held }, (_, i) => flood(i));
    const target = Roster.open(network, [owner(0), owner(1), ...full], now);
    const told = vi.fn(() => {
      expect(target.revoked(bytes(46))).toBe(true);
    });
    target.watch(told);
    const revoke = record(network, seeds[0], {
      kind: RecordKind.REVOKE,
      subjectNoiseKey: bytes(46),
    });
    const removal = record(network, seeds[0], {
      kind: RecordKind.OWNER_REMOVE,
      subjectSigningKey: ed25519.getPublicKey(id(50, 0)),
    });
    const more = Array.from({ length: 20 }, (_, i) => flood(held + i));
    expect(applyRecords(target, [...more, revoke, removal], now)).toBe(true);
    expect(target.revoked(bytes(46))).toBe(true);
    expect(target.records()).toContainEqual(removal);
    expect(told).toHaveBeenCalledOnce();
  },
  60_000,
);

test("services leave room for revokes and an owner's removal", () => {
  const full = Array.from({ length: maxServiceRecords }, (_, i) => service(i));
  const target = Roster.open(network, [owner(0), owner(1), ...full], now);
  const [more] = target.apply([service(maxServiceRecords)], now).results;
  expect(more).toMatchObject({ accepted: false, code: "limit" });
  const revoke = record(network, seeds[0], {
    kind: RecordKind.REVOKE,
    subjectNoiseKey: bytes(46),
  });
  const removal = record(network, seeds[0], {
    kind: RecordKind.OWNER_REMOVE,
    subjectSigningKey: ed25519.getPublicKey(seeds[1]),
  });
  expect(target.apply([revoke, removal], now).results.every((r) => r.accepted)).toBe(true);
  expect(target.revoked(bytes(46))).toBe(true);
  expect(target.owners()).toHaveLength(1);
  expect(target.services(now)).toEqual([]);
}, 60_000);

// The copies of a removed owner's grants fit only together with its removal,
// which comes last here.
test("takes the removal of an owner that signed all a roster admits", () => {
  const signing = Array.from({ length: maxServices }, (_, i) => ed25519.getPublicKey(id(41, i)));
  const grants = (seed: Uint8Array, seq: number) => [
    ...signing.map((key, i) =>
      record(network, seed, {
        kind: RecordKind.SERVICE,
        seq: BigInt(seq),
        subjectSigningKey: key,
        subjectNoiseKey: id(42, i),
        nodeId: id(43, i, 16),
        expiresMs: BigInt(now + 60_000),
        name: "Files",
        app: "example.files",
      }),
    ),
    ...Array.from({ length: maxMembers }, (_, i) => member(seed, i, seq)),
  ];
  const owners = [owner(0), owner(1)];
  const target = Roster.open(network, [...owners, ...grants(seeds[1], now - 1)], now);
  expect(target.services(now)).toHaveLength(maxServices);
  const removal = record(network, seeds[0], {
    kind: RecordKind.OWNER_REMOVE,
    subjectSigningKey: ed25519.getPublicKey(seeds[1]),
  });
  const copies = grants(seeds[0], now);
  expect(applyRecords(target, [...copies, removal], now)).toBe(true);
  const want = Roster.open(network, [...owners, ...copies, removal], now);
  expect(target.records()).toEqual(want.records());
  expect(target.services(now)).toHaveLength(maxServices);
  expect(target.members(now)).toHaveLength(maxMembers);
}, 60_000);
