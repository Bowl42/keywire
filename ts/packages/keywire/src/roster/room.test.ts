// The room a roster has for members and services (spec/roster.md, Merge):
// those not admitted yet take it too, so that nothing hidden comes out later
// and holds off every merge, revokes and removals included (Go:
// room_test.go).
import { ed25519 } from "@noble/curves/ed25519.js";
import { hexToBytes as h } from "@noble/hashes/utils.js";
import { describe, expect, test } from "vitest";
import vectors from "../../../../../testdata/vectors/roster/room.json";
import { RecordKind } from "../gen/keywire/v1/roster_pb.ts";
import { bytes, now, record } from "../guest/test-fixture.ts";
import type { Projection } from "./admission.ts";
import { networkID, type Record } from "./envelope.ts";
import {
  maxMembers,
  maxServiceLifetime,
  maxServices,
  memberGrace,
  memberRetention,
} from "./limits.ts";
import { merge } from "./merge.ts";
import { fresh } from "./order.ts";
import { Roster } from "./state.ts";

const hour = 3_600_000;
const day = 24 * hour;

describe("room vectors", () => {
  const network = h(vectors.network_id);
  const base = merge([], network, vectors.roster.map(h), vectors.now).next!;
  test("cover the cases", () => expect(vectors.cases.length).toBeGreaterThanOrEqual(40));
  for (const c of vectors.cases) {
    test(c.name, () => {
      const { result } = merge(base.records, network, c.apply.map(h), vectors.now);
      expect(result.error ?? "").toBe(c.error);
      const accepted = c.error === "";
      expect(result.results).toEqual(
        c.apply.map(() => ({ accepted, code: c.error, changed: accepted })),
      );
    });
  }
});

const seeds = { a: bytes(1), b: bytes(2), c: bytes(3) };
type Name = keyof typeof seeds;
const network = networkID(ed25519.getPublicKey(seeds.a)).slice();
const nodeIds = { a: bytes(31, 16), b: bytes(32, 16), c: bytes(33, 16) };
const id = (kind: number, i: number, length = 32) => {
  const b = bytes(1, length);
  b.set([kind, i >> 8, i & 255]);
  return b;
};
const owner = (n: Name) =>
  record(network, seeds.a, {
    kind: RecordKind.OWNER_ADD,
    subjectSigningKey: ed25519.getPublicKey(seeds[n]),
    subjectNoiseKey: ed25519.getPublicKey(seeds[n]),
    nodeId: nodeIds[n],
    name: "Node",
  });
const owners = [owner("a"), owner("b"), owner("c")];
const removal = record(network, seeds.a, {
  kind: RecordKind.OWNER_REMOVE,
  subjectSigningKey: ed25519.getPublicKey(seeds.b),
});

type Fields = { seq?: number; expires?: number; nodeId?: Uint8Array };
const service = (signer: Name, kind: number, i: number, f: Fields = {}) =>
  record(network, seeds[signer], {
    kind: RecordKind.SERVICE,
    seq: BigInt(f.seq ?? now),
    subjectSigningKey: ed25519.getPublicKey(id(kind, i)),
    subjectNoiseKey: id(kind + 1, i),
    nodeId: f.nodeId ?? id(kind + 2, i, 16),
    expiresMs: BigInt(f.expires ?? now + 10 * day),
    name: "Files",
    app: "example.files",
  });
const member = (signer: Name, kind: number, i: number) =>
  record(network, seeds[signer], {
    kind: RecordKind.MEMBER,
    seq: BigInt(now),
    subjectNoiseKey: id(kind, i),
    expiresMs: BigInt(now + 10 * day),
    name: "Phone",
  });

// lapsed is a service record that expired long ago and that retention drops
// after dropped.
const dropped = now + hour;
const lapsed = { seq: dropped - maxServiceLifetime - memberRetention, expires: 1 };

const admitted = (p: Projection, role: "member" | "service", at: number) =>
  [...p.admitted.values()].filter((a) => a.role === role && fresh(a.expires, at, memberGrace))
    .length;

type State = { records: Record[]; projection: Projection };

describe.each<[string, "member" | "service", (i: number) => Uint8Array[]]>([
  [
    "services behind the NodeID of a lapsed one",
    "service",
    (i) => [service("b", 60, i, lapsed), service("b", 50, i, { nodeId: id(62, i, 16) })],
  ],
  [
    "services behind the NodeID of an owner",
    "service",
    (i) => [service("b", 50, i, i === 0 ? { nodeId: nodeIds.b } : {})],
  ],
  [
    "services behind records of an owner too far ahead",
    "service",
    (i) => [
      service("c", 50, i, { seq: now + 9 * day }),
      service("b", 50, i, { seq: now + 9 * day + 1, expires: 1 }),
    ],
  ],
  [
    "members behind the Noise key of a lapsed service",
    "member",
    (i) => [service("b", 60, i, lapsed), member("b", 61, i)],
  ],
])("%s", (_, role, grant) => {
  const limit = role === "service" ? maxServices : maxMembers;
  const grants = Array.from({ length: limit + 1 }, (_, i) => grant(i));

  test("are refused past the limit", { timeout: 60_000 }, () => {
    const { result, next } = merge([], network, [...owners, ...grants.flat()], now);
    expect(result.error).toBe("limit");
    expect(next).toBeUndefined();
  });

  test("hold off no revoke, removal or opening later", { timeout: 60_000 }, () => {
    const envs = [...owners, ...grants.slice(0, limit).flat()];
    const { records } = merge([], network, envs, now).next!;
    for (const at of [dropped - 1, dropped, dropped + 1]) {
      const revoke = record(network, seeds.a, {
        kind: RecordKind.REVOKE,
        subjectNoiseKey: bytes(70),
      });
      const check = ({ result, next }: { result: { error?: string }; next?: State }) => {
        expect(result.error).toBeUndefined();
        expect(admitted(next!.projection, role, at)).toBeLessThanOrEqual(limit);
        return next!;
      };
      check(merge(records, network, [revoke], at));
      // Removed without copies, b leaves the records of c it hid.
      const left = check(merge(records, network, [removal], at));
      expect(left.projection.owners).toHaveLength(2);
    }
    const opened = Roster.open(
      network,
      records.map((r) => r.envelope),
      dropped + 1,
    );
    expect(opened.owners()).toHaveLength(3);
  });
});

test("a roster stored with more members than a merge takes stays open", { timeout: 60_000 }, () => {
  const members = Array.from({ length: maxMembers + 2 }, (_, i) => member("b", 80, i));
  const s = Roster.open(network, [...owners, ...members], now);
  expect(s.members(now)).toHaveLength(maxMembers + 2);
  expect(s.apply([member("a", 81, 0)], now).error).toBe("limit");
  // A member granted anew takes no more room, nor does a service any of it.
  expect(s.apply([member("a", 80, 0), service("a", 50, 0)], now).error).toBeUndefined();
  const revoke = record(network, seeds.a, {
    kind: RecordKind.REVOKE,
    subjectNoiseKey: id(80, 0),
  });
  expect(s.apply([revoke], now).error).toBeUndefined();
  expect(s.members(now)).toHaveLength(maxMembers + 1);
  expect(s.apply([removal], now).error).toBeUndefined();
  expect(s.members(now)).toEqual([]);
});

test("together within together tells the watchers once, after the outer one", () => {
  const s = Roster.open(network, owners, now);
  let told = 0;
  s.watch(() => told++);
  const changed = s.together(() => {
    expect(s.together(() => s.apply([member("a", 80, 0)], now))).toBe(true);
    expect(told).toBe(0);
    expect(s.together(() => s.apply([member("a", 80, 0)], now))).toBe(false);
    s.apply([member("a", 80, 1)], now);
    expect(told).toBe(0);
  });
  expect(changed).toBe(true);
  expect(told).toBe(1);
  // One that throws within still counts toward the outer one.
  s.together(() => {
    expect(() =>
      s.together(() => {
        s.apply([member("a", 80, 2)], now);
        throw new Error("stop");
      }),
    ).toThrow("stop");
    expect(told).toBe(1);
  });
  expect(told).toBe(2);
  s.apply([member("a", 80, 3)], now);
  expect(told).toBe(3);
});
