import { hexToBytes as h, bytesToHex as hex } from "@noble/hashes/utils.js";
import { describe, expect, test } from "vitest";
import credentialVectors from "../../../../../testdata/vectors/roster/credentials.json";
import envelopeVectors from "../../../../../testdata/vectors/roster/envelopes.json";
import mergeVectors from "../../../../../testdata/vectors/roster/merge.json";
import networkVectors from "../../../../../testdata/vectors/roster/network_id.json";
import serviceVectors from "../../../../../testdata/vectors/roster/services.json";
import { networkID, parse } from "./envelope.ts";
import type { RosterCode } from "./errors.ts";
import { Roster } from "./state.ts";
import type { ApplyResult } from "./types.ts";

const network = h(envelopeVectors.network_id);
const genesis = h(envelopeVectors.cases.find((c) => c.name === "valid-owner_add")!.envelope);

describe("network ID vectors", () => {
  test("cover at least three networks", () =>
    expect(networkVectors.cases.length).toBeGreaterThanOrEqual(3));
  for (const c of networkVectors.cases) {
    test(c.name, () => expect(hex(networkID(h(c.genesis_pub)))).toBe(c.network_id));
  }
});

describe("envelope vectors", () => {
  for (const c of envelopeVectors.cases) {
    test(c.name, () => {
      const env = h(c.envelope);
      const s = Roster.open(network, [genesis], envelopeVectors.now);
      const result = s.apply([env], envelopeVectors.now);
      expect(result.error).toBeUndefined();
      const input = result.results[0]!;
      const got: {
        ok: boolean;
        code?: RosterCode;
        record_id?: string;
        signer?: string;
        payload?: object;
      } = {
        ok: input.accepted,
      };
      if (input.code) got.code = input.code;
      if (input.accepted) {
        const r = parse(env, network);
        got.record_id = r.id;
        got.signer = r.signer;
        got.payload = {
          kind: r.p.kind,
          seq: r.p.seq,
          ...(r.noise && { subject_noise_key: r.noise }),
          ...(r.signing && { subject_signing_key: r.signing }),
          ...(r.p.expiresMs && { expires_ms: r.p.expiresMs }),
          ...(r.p.name && { name: r.p.name }),
          ...(r.p.endpoints.length && { endpoints: r.p.endpoints }),
          ...(r.p.relays.length && { relays: r.p.relays }),
          ...(r.p.meta.length && { meta: hex(r.p.meta) }),
          ...(r.p.nodeId.length && { node_id: hex(r.p.nodeId) }),
          ...(r.p.temporary && { temporary: true }),
          ...(r.p.pinnedOwnerAdds.length && { pinned_owner_adds: r.p.pinnedOwnerAdds.map(hex) }),
          ...(r.p.app && { app: r.p.app }),
          ...(r.p.relayIds.length && { relay_ids: r.p.relayIds.map(hex) }),
        };
      }
      expect(got).toEqual(c.expect);
    });
  }
  test("cover every per-envelope rejection code", () => {
    const seen = new Set(envelopeVectors.cases.map((c) => c.expect.code));
    const codes: RosterCode[] = [
      "size",
      "version",
      "signer_key",
      "signature",
      "field_unknown",
      "field_order",
      "field_duplicate",
      "wire_type",
      "varint",
      "default_encoded",
      "trailing",
      "kind",
      "field_missing",
      "field_forbidden",
      "range",
      "name",
      "meta",
      "endpoint",
      "key",
      "pin",
      "app",
      "relay_id",
      "genesis",
      "expired",
      "not_owner",
    ];
    for (const code of codes) expect(seen.has(code), code).toBe(true);
  });
});

const roles = { member: 1, owner: 2, service: 4 };

// nonzeroDigests are the service digests of the buckets that have records.
function nonzeroDigests(s: Roster) {
  const all = s.serviceDigests();
  return Array.from({ length: all.length / 32 }, (_, bucket) => ({
    bucket,
    digest: hex(all.subarray(bucket * 32, (bucket + 1) * 32)),
  })).filter((d) => d.digest !== "0".repeat(64));
}

type MergeFile = Pick<typeof mergeVectors, "network_id" | "keys">;

function snapshot(file: MergeFile, s: Roster, r: ApplyResult, now: number, expected: object) {
  const admitted: { noise: string; role: number; name: string }[] = [];
  const notAdmitted: string[] = [];
  for (const key of file.keys) {
    const a = s.admitted(h(key.noise), now);
    if (a) admitted.push({ noise: key.noise, role: roles[a.role], name: a.name });
    else notAdmitted.push(key.noise);
  }
  const services = s.services(now).map((v) => ({
    signing: hex(v.signingKey),
    noise: hex(v.noiseKey),
    node_id: hex(v.nodeId),
    app: v.app,
    name: v.name,
    ...(v.endpoints.length && { endpoints: v.endpoints }),
    expires: v.expiresMs,
    signer: hex(v.signer),
    conflict: v.conflict,
  }));
  const serviceDigests = nonzeroDigests(s);
  return {
    ...(services.length && { services }),
    ...(serviceDigests.length && { service_digests: serviceDigests }),
    ...(Object.hasOwn(expected, "network_name") && { network_name: s.networkName() ?? "" }),
    ...(s.retired() && { retired: true }),
    ...(s.orphaned() && { orphaned: true }),
    error: r.error ?? null,
    results: r.results.map((input) => ({
      accepted: input.accepted,
      ...(input.code && { code: input.code }),
      changed: input.changed,
    })),
    changed: r.changed,
    owners: s.owners().map((o) => ({
      signing: hex(o.signingKey),
      noise: hex(o.noiseKey),
      node_id: hex(o.nodeId),
      name: o.name,
      endpoints: o.endpoints,
      conflict: o.conflict,
    })),
    members: s.members(now).map((m) => ({
      noise: hex(m.noiseKey),
      name: m.name,
      expires: m.expiresMs,
      signer: hex(m.signer),
      ...(m.signingKey && { signing_key: hex(m.signingKey) }),
      ...(m.app && { app: m.app }),
    })),
    admitted,
    not_admitted: notAdmitted,
    retained: s.records().map((env) => parse(env, h(file.network_id)).id),
    digests: s
      .digests()
      .map((d) => ({ signer: hex(d.signer), max_seq: d.maxSeq, digest: hex(d.digest) })),
  };
}

for (const [title, file, least] of [
  ["merge vectors", mergeVectors, 18],
  ["service vectors", serviceVectors, 20],
] as const) {
  describe(title, () => {
    test("cover the scenarios", () => expect(file.scenarios.length).toBeGreaterThanOrEqual(least));
    for (const scenario of file.scenarios) {
      test(scenario.name, () => {
        const s = Roster.open(h(file.network_id), [], 0);
        for (const [i, step] of scenario.steps.entries()) {
          const result = s.apply(step.apply.map(h), step.now);
          expect(snapshot(file, s, result, step.now, step.expect), `step ${i}`).toEqual(
            step.expect,
          );
        }
      });
    }
  });
}

describe("credential vectors", () => {
  const s = Roster.open(
    h(credentialVectors.network_id),
    credentialVectors.roster.map(h),
    credentialVectors.now,
  );
  for (const c of credentialVectors.cases) {
    test(c.name, () => {
      const records = s.credentials(h(c.noise), credentialVectors.now);
      expect(records.map(hex)).toEqual(c.expect);
      if (!records.length) return;
      const receiver = Roster.open(h(credentialVectors.network_id), [], credentialVectors.now);
      const result = receiver.apply(records, credentialVectors.now);
      expect(result.error).toBeUndefined();
      expect(result.results.every((r) => r.accepted)).toBe(true);
      expect(receiver.admitted(h(c.noise), credentialVectors.now)).toEqual(
        s.admitted(h(c.noise), credentialVectors.now),
      );
    });
  }
});
