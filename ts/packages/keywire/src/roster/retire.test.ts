// Retirement of the genesis owner (spec/roster.md, Retirement): what a
// stolen genesis key, a removed owner or a second genesis-retire of one
// signer can and cannot do, in any order of arrival (Go: retire_test.go).
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex as hex } from "@noble/hashes/utils.js";
import { Roster as LegacyRoster } from "keywire-legacy";
import { expect, test } from "vitest";
import { RecordKind } from "../gen/keywire/v1/roster_pb.ts";
import { bytes, now, record } from "../guest/test-fixture.ts";
import { networkID, parse } from "./envelope.ts";
import { compareBytes } from "./scan.ts";
import { Roster } from "./state.ts";

const seeds = { a: bytes(11), b: bytes(12), c: bytes(13), d: bytes(14), phone: bytes(15) };
type Name = keyof typeof seeds;
const pub = (n: Name) => ed25519.getPublicKey(seeds[n]);
const noise = (n: Name) => sha256(Uint8Array.of(0x6e, ...pub(n)));
const network = networkID(pub("a")).slice();

let seq = 1n;
function add(signer: Name, subject: Name, extra = {}): Uint8Array {
  return record(network, seeds[signer], {
    kind: RecordKind.OWNER_ADD,
    seq: BigInt(now) - 10_000n + seq++,
    subjectSigningKey: pub(subject),
    subjectNoiseKey: noise(subject),
    name: subject,
    nodeId: sha256(Uint8Array.of(0x64, ...pub(subject))).subarray(0, 16),
    ...extra,
  });
}
function remove(signer: Name, subject: Name, at?: bigint): Uint8Array {
  return record(network, seeds[signer], {
    kind: RecordKind.OWNER_REMOVE,
    seq: at ?? BigInt(now) - 10_000n + seq++,
    subjectSigningKey: pub(subject),
  });
}
function member(signer: Name, subject: Name): Uint8Array {
  return record(network, seeds[signer], {
    kind: RecordKind.MEMBER,
    seq: BigInt(now) - 10_000n + seq++,
    subjectNoiseKey: noise(subject),
    name: subject,
    expiresMs: BigInt(now + 3_600_000),
  });
}
function id(env: Uint8Array): Uint8Array {
  return sha256(env);
}
function retire(signer: Name, s: bigint, ...pinned: Uint8Array[]): Uint8Array {
  return record(network, seeds[signer], {
    kind: RecordKind.GENESIS_RETIRE,
    seq: BigInt(now) - 5_000n + s,
    subjectSigningKey: pub("a"),
    pinnedOwnerAdds: pinned.map(id).sort(compareBytes),
  });
}

const genesis = add("a", "a");
const ab = add("a", "b");
const ac = add("a", "c");
const ad = add("a", "d");

function owners(r: Roster): string[] {
  return r.owners().map((o) => hex(o.signingKey));
}
function names(...n: Name[]): string[] {
  return n.map((x) => hex(pub(x))).sort();
}
function open(...envs: Uint8Array[]): Roster {
  const r = Roster.open(network, [], now);
  const result = r.apply(envs, now);
  expect(result.error).toBeUndefined();
  for (const input of result.results) expect(input.code).toBe("");
  return r;
}

test("a retired genesis key takes nothing back, alone or through an owner it adds", () => {
  const r = open(genesis, ab, ac, retire("b", 1n, ab, ac));
  expect(owners(r)).toEqual(names("b", "c"));
  expect(r.retired()).toBe(true);
  r.apply([ad, retire("d", 2n, ad)], now);
  expect(owners(r)).toEqual([]);
  expect(r.orphaned()).toBe(true);
  r.apply([member("a", "phone"), add("a", "a", { seq: BigInt(now) })], now);
  expect(r.admitted(noise("phone"), now)).toBeUndefined();
  expect(r.admitted(noise("a"), now)).toBeUndefined();
});

test("a removed retiring owner cannot raise an unpinned owner with a second genesis-retire", () => {
  const first = retire("b", 1n, ab, ac);
  const r = open(genesis, ab, ac, ad, first, remove("c", "b"));
  expect(owners(r)).toEqual(names("c"));
  // Whatever its ids, two of b's genesis-retires leave b's pins empty;
  // more of them keep two, never one.
  for (let s = 10n; s < 14n; s++) r.apply([retire("b", s, ad)], now);
  expect(owners(r)).toEqual([]);
  expect(r.orphaned()).toBe(true);
  const kept = r
    .records()
    .map((env) => parse(env, network))
    .filter((x) => x.p.kind === RecordKind.GENESIS_RETIRE);
  expect(kept.length).toBe(2);
});

test("removed owners gain nothing from retiring or back-dated removals", () => {
  const r = open(genesis, ab, ac, remove("a", "c"));
  r.apply([retire("c", 1n, ac)], now);
  expect(r.orphaned()).toBe(true);
  const s = open(genesis, ab, ac, ad, remove("a", "d"), retire("b", 1n, ab, ac));
  s.apply([remove("d", "b", 1n), remove("d", "c", 2n)], now);
  expect(s.orphaned()).toBe(true);
});

test("an owner removed before retirement stays barred, and the roster reopens whole", () => {
  const r = open(genesis, ab, ac, member("b", "c"), remove("a", "c"), retire("b", 1n, ab));
  expect(owners(r)).toEqual(names("b"));
  expect(r.admitted(noise("c"), now)).toBeUndefined();
  const reopened = Roster.open(network, r.records(), now);
  expect(reopened.records()).toEqual(r.records());
  expect(owners(reopened)).toEqual(owners(r));
});

function permutations<T>(items: T[]): T[][] {
  if (items.length <= 1) return [items];
  return items.flatMap((x, i) =>
    permutations([...items.slice(0, i), ...items.slice(i + 1)]).map((p) => [x, ...p]),
  );
}

// applyEach merges envs one at a time, holding one refused for its signer
// until the next, as sync sends it again.
function applyEach(envs: Uint8Array[]): Roster {
  const r = Roster.open(network, [], now);
  let held: Uint8Array[] = [];
  for (const env of envs) {
    const batch = [...held, env];
    const result = r.apply(batch, now);
    held = batch.filter((_, i) => !result.results[i]!.accepted);
  }
  if (held.length) r.apply(held, now);
  return r;
}

test("every order of arrival leaves the same roster as one merge", () => {
  const higherAB = add("a", "b", { seq: BigInt(now), subjectNoiseKey: noise("phone") });
  const records = [
    genesis,
    ab,
    ac,
    ad,
    retire("b", 1n, ab, ac),
    retire("d", 2n, ab, ac, ad),
    remove("a", "c"),
    higherAB,
    retire("b", 3n, ab),
  ];
  const want = open(...records).records();
  const head = records.slice(0, 3);
  for (const order of permutations(records.slice(3))) {
    expect(applyEach([...head, ...order]).records()).toEqual(want);
  }
  // Every order of the full set, records arriving before their signers'
  // owner-adds included, for a sample.
  const all = permutations(records.slice(0, 6));
  for (let i = 0; i < all.length; i += 7) {
    expect(applyEach([...all[i]!, ...records.slice(6)]).records()).toEqual(want);
  }
}, 120_000);

test("the revocation set carries genesis-retires after owner-removes, or leaves them out", () => {
  const r = open(genesis, ab, ac, remove("a", "c"), retire("b", 1n, ab));
  const kinds = (set: Uint8Array[]) => set.map((env) => parse(env, network).p.kind);
  expect(kinds(r.revocations())).toEqual([
    RecordKind.OWNER_ADD,
    RecordKind.OWNER_ADD,
    RecordKind.OWNER_ADD,
    RecordKind.OWNER_REMOVE,
    RecordKind.GENESIS_RETIRE,
  ]);
  expect(kinds(r.revocations(false))).not.toContain(RecordKind.GENESIS_RETIRE);
});

test("an earlier version refuses a genesis-retire alone and keeps the genesis owner", () => {
  const legacy = LegacyRoster.open(network, [genesis, ab], now);
  const revoke = record(network, seeds.b, {
    kind: RecordKind.REVOKE,
    seq: BigInt(now) - 1_000n,
    subjectNoiseKey: noise("phone"),
  });
  const result = legacy.apply([retire("b", 1n, ab), revoke, member("a", "phone")], now);
  expect(result.results.map((r) => [r.accepted, r.code])).toEqual([
    [false, "kind"],
    [true, ""],
    [true, ""],
  ]);
  expect(legacy.owners().map((o) => hex(o.signingKey))).toEqual(names("a", "b"));
  // What it holds opens here, and the retirement it never took is taken
  // from a device that read it.
  const current = Roster.open(network, legacy.records(), now);
  expect(current.retired()).toBe(false);
  current.apply([retire("b", 1n, ab)], now);
  expect(owners(current)).toEqual(names("b"));
  // And what this version holds does not open there.
  expect(() => LegacyRoster.open(network, current.records(), now)).toThrow(/kind/);
});
