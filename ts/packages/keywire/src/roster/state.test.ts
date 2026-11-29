import { hexToBytes as h } from "@noble/hashes/utils.js";
import { expect, test, vi } from "vitest";
import vectors from "../../../../../testdata/vectors/roster/envelopes.json";
import mergeVectors from "../../../../../testdata/vectors/roster/merge.json";
import { Roster, RosterError } from "../index.ts";
import { memberGrace, memberRetention, revokeRetention } from "./limits.ts";
import { fresh, tooOld } from "./order.ts";

const network = h(vectors.network_id);
const now = vectors.now;
const vector = (name: string) => h(vectors.cases.find((c) => c.name === name)!.envelope);
const genesis = vector("valid-owner_add");

test("exposes retained revocations separately from expired or absent membership", () => {
  const own = h(vectors.keys.find((k) => k.name === "phone-1")!.noise);
  const s = Roster.open(network, [genesis, vector("valid-member")], now);
  expect(s.revoked(own)).toBe(false);
  expect(s.admitted(own, now + 40 * 24 * 60 * 60_000)).toBeUndefined();
  expect(s.revoked(own)).toBe(false);
  s.apply([vector("valid-revoke")], now);
  expect(s.revoked(own)).toBe(true);
  expect(s.revoked(new Uint8Array(32).fill(9))).toBe(false);
  expect(Roster.open(network, s.records(), now).revoked(own)).toBe(true);
});

test("verifies and rejects envelopes without crypto.subtle", () => {
  vi.stubGlobal("crypto", { subtle: undefined });
  try {
    expect(globalThis.crypto.subtle).toBeUndefined();
    const s = Roster.open(network, [], now);
    const result = s.apply([genesis, vector("signature-bit-flipped")], now);
    expect(result).toEqual({
      changed: true,
      results: [
        { accepted: true, code: "", changed: true },
        { accepted: false, code: "signature", changed: false },
      ],
    });
  } finally {
    vi.unstubAllGlobals();
  }
});

test("rejects an oversized batch atomically before allocating input results", () => {
  const s = Roster.open(network, [genesis], now);
  const before = s.records();
  expect(
    s.apply(
      Array.from({ length: 513 }, () => genesis),
      now,
    ),
  ).toEqual({
    results: [],
    changed: false,
    error: "limit",
  });
  expect(s.records()).toEqual(before);
});

test.each([
  ["too-long", "size"],
  ["sequence-too-large", "range"],
  ["expiry-too-large", "range"],
])("rejects %s without changing state", (name, code) => {
  const s = Roster.open(network, [genesis], now);
  const before = s.records();
  expect(s.apply([vector(name)], now)).toEqual({
    results: [{ accepted: false, code, changed: false }],
    changed: false,
  });
  expect(s.records()).toEqual(before);
});

test("open rejects invalid storage and network IDs", () => {
  expect(() => Roster.open(new Uint8Array(31), [], now)).toThrow("bad network ID length");
  expect(() => Roster.open(network, [vector("signature-bit-flipped")], now)).toThrow(
    new RosterError("signature"),
  );
  expect(() =>
    Roster.open(
      network,
      Array.from({ length: 2049 }, () => genesis),
      now,
    ),
  ).toThrow(new RosterError("limit"));
});

test("open drops members that expired while stored", () => {
  const member = vector("valid-member");
  const s = Roster.open(network, [genesis, member], now);
  expect(s.records()).toHaveLength(2);
  const later = now + 31 * 24 * 60 * 60 * 1000 + memberRetention + 1;
  const restored = Roster.open(network, s.records(), later);
  expect(restored.records()).toEqual([genesis]);
  expect(restored.members(later)).toEqual([]);
});

test("open replays stored envelopes independent of their order", () => {
  const scenario = mergeVectors.scenarios.find(
    (s) => s.name === "removed-owner-preserves-descendant-standing",
  )!;
  const s = Roster.open(network, [], now);
  for (const step of scenario.steps) s.apply(step.apply.map(h), step.now);
  const restored = Roster.open(network, s.records().reverse(), now);
  expect(restored.records()).toEqual(s.records());
  expect(restored.owners()).toEqual(s.owners());
  expect(restored.members(now)).toEqual(s.members(now));
  expect(restored.digests()).toEqual(s.digests());
  for (const key of mergeVectors.keys) {
    expect(restored.admitted(h(key.noise), now)).toEqual(s.admitted(h(key.noise), now));
    expect(restored.credentials(h(key.noise), now)).toEqual(s.credentials(h(key.noise), now));
  }
});

test("owns input buffers and returns copies of every public byte array", () => {
  const net = network.slice();
  const env = genesis.slice();
  const s = Roster.open(net, [env, vector("valid-node-with-relays")], now);
  const records = s.records();
  const owners = s.owners();
  const digests = s.digests();
  const noise = owners[0]!.noiseKey;
  const credentials = s.credentials(noise, now);
  net.fill(0);
  env.fill(0);
  for (const r of s.records()) r.fill(0);
  const owner = s.owners()[0]!;
  owner.signingKey.fill(0);
  owner.noiseKey.fill(0);
  owner.endpoints.fill("ws://changed");
  owner.relays.fill("ws://changed");
  owner.name = "changed";
  for (const d of s.digests()) {
    d.signer.fill(0);
    d.digest.fill(0);
  }
  for (const r of s.credentials(noise, now)) r.fill(0);
  expect(s.records()).toEqual(records);
  expect(s.owners()).toEqual(owners);
  expect(s.digests()).toEqual(digests);
  expect(s.credentials(noise, now)).toEqual(credentials);
  expect(s.apply([genesis], now).results[0]!.accepted).toBe(true);
  s.apply([vector("valid-member")], now);
  const members = s.members(now);
  for (const m of s.members(now)) {
    m.noiseKey.fill(0);
    m.signer.fill(0);
  }
  expect(s.members(now)).toEqual(members);
});

test("matches negative and zero cutoff arithmetic", () => {
  expect(fresh(0, memberGrace - 1, memberGrace)).toBe(true);
  expect(fresh(0, memberGrace, memberGrace)).toBe(false);
  expect(fresh(1, memberGrace, memberGrace)).toBe(true);
  expect(fresh(1, memberGrace + 1, memberGrace)).toBe(false);
  expect(tooOld(0, memberRetention - 1)).toBe(false);
  expect(tooOld(0, memberRetention)).toBe(false);
  expect(tooOld(0, memberRetention + 1)).toBe(true);
  expect(fresh(0, revokeRetention - 1, revokeRetention)).toBe(true);
  expect(fresh(0, revokeRetention, revokeRetention)).toBe(false);
});

test("projects what node and member records say for the application", () => {
  const s = Roster.open(
    network,
    [genesis, vector("valid-node-with-meta-at-limit"), vector("valid-member-with-meta")],
    now,
  );
  expect(s.owners()[0]!.meta).toEqual(new Uint8Array(256).fill(0xa5));
  expect(s.members(now).map((m) => m.meta)).toEqual([new Uint8Array([0x00, 0x01, 0xff])]);
});
