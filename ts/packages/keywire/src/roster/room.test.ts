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
const owner = (n: Name, signer: Name = "a", seq = now - 1000) =>
  record(network, seeds[signer], {
    kind: RecordKind.OWNER_ADD,
    seq: BigInt(seq),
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
const member = (signer: Name, kind: number, i: number, f: Fields = {}) =>
  record(network, seeds[signer], {
    kind: RecordKind.MEMBER,
    seq: BigInt(f.seq ?? now),
    subjectNoiseKey: id(kind, i),
    expiresMs: BigInt(f.expires ?? now + 10 * day),
    name: "Phone",
  });
const revoke = (noise: Uint8Array) =>
  record(network, seeds.a, { kind: RecordKind.REVOKE, subjectNoiseKey: noise });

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
      const check = ({ result, next }: { result: { error?: string }; next?: State }) => {
        expect(result.error).toBeUndefined();
        expect(admitted(next!.projection, role, at)).toBeLessThanOrEqual(limit);
        return next!;
      };
      check(merge(records, network, [revoke(bytes(70))], at));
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

describe.each([
  {
    role: "members",
    limit: maxMembers,
    grant: (signer: Name, i: number, f?: Fields) => member(signer, 80, i, f),
    other: service("a", 50, 0),
    noise: (i: number) => id(80, i),
    count: (s: Roster, at: number) => s.members(at).length,
  },
  {
    role: "services",
    limit: maxServices,
    grant: (signer: Name, i: number, f?: Fields) => service(signer, 50, i, f),
    other: member("a", 80, 0),
    noise: (i: number) => id(51, i),
    count: (s: Roster, at: number) => s.services(at).length,
  },
])("more $role than a merge takes", ({ limit, grant, other, noise, count }) => {
  // What a roster that lists n at now, more than a merge takes, still
  // merges: what takes a key away and what adds none, but not one more.
  const staysOpen = (s: Roster, n: number) => {
    expect(count(s, now)).toBe(n);
    expect(s.apply([grant("a", n)], now).error).toBe("limit");
    // One granted anew takes no more room, nor does the other role any of it.
    expect(s.apply([grant("a", 0), other], now).error).toBeUndefined();
    expect(count(s, now)).toBe(n);
    expect(s.apply([revoke(noise(0))], now).error).toBeUndefined();
    expect(count(s, now)).toBe(n - 1);
    expect(s.apply([grant("a", n)], now).error).toBe("limit");
    expect(count(Roster.open(network, s.records(), now), now)).toBe(n - 1);
    // Without copies, what b signed goes with it.
    expect(s.apply([removal], now).error).toBeUndefined();
    expect(s.owners()).toHaveLength(2);
    expect(count(s, now)).toBe(0);
  };

  test("stay open where they were stored", { timeout: 60_000 }, () => {
    const grants = Array.from({ length: limit + 2 }, (_, i) => grant("b", i));
    staysOpen(Roster.open(network, [...owners, ...grants], now), limit + 2);
  });

  // As many as a merge takes expire, and as many more are granted; then the
  // clock is set back to before the first expired, and all count again.
  test("stay open after the clock is set back", { timeout: 60_000 }, () => {
    const s = Roster.open(network, owners, now);
    for (const [half, at] of [now, now + 2 * hour].entries()) {
      const grants = Array.from({ length: limit }, (_, i) =>
        grant("b", half * limit + i, { expires: at + hour }),
      );
      expect(s.apply(grants, at).error).toBeUndefined();
      expect(count(s, at)).toBe(limit);
    }
    const reopened = Roster.open(network, s.records(), now);
    staysOpen(s, 2 * limit);
    staysOpen(reopened, 2 * limit);
  });

  // An owner that lost its standing with the one that added it, and was not
  // removed itself, brings back what it signed as it is added again: past
  // the limit, its owner-add is what is refused.
  test("refuse the owner that brings them back", { timeout: 60_000 }, () => {
    const s = Roster.open(network, [owner("a"), owner("b"), owner("c", "b")], now);
    const apply = (...envs: Uint8Array[]) => s.apply(envs, now).error;
    expect(apply(grant("c", limit), grant("c", limit + 1))).toBeUndefined();
    expect(count(s, now)).toBe(2);
    expect(apply(removal)).toBeUndefined();
    expect(s.owners()).toHaveLength(1);
    expect(count(s, now)).toBe(0);
    const grants = Array.from({ length: limit - 1 }, (_, i) => grant("a", i));
    expect(apply(...grants)).toBeUndefined();
    const back = owner("c", "a", now);
    expect(apply(back)).toBe("limit");
    expect(s.owners()).toHaveLength(1);
    expect(count(s, now)).toBe(limit - 1);
    expect(apply(revoke(noise(limit)))).toBeUndefined();
    expect(apply(back)).toBeUndefined();
    expect(s.owners()).toHaveLength(2);
    expect(count(s, now)).toBe(limit);
  });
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
