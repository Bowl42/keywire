// Prints apply time for a full roster; run with `pnpm perf`.
import { create, toBinary } from "@bufbuild/protobuf";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes } from "@noble/hashes/utils.js";
import { expect, test } from "vitest";
import { RecordKind, RecordPayloadSchema } from "../gen/keywire/v1/roster_pb.ts";
import { networkID } from "./envelope.ts";
import { maxBatch, maxOwners, maxRecords } from "./limits.ts";
import { Roster } from "./state.ts";

test("apply 2048 valid records", { timeout: 60_000 }, () => {
  const utf8 = new TextEncoder();
  const now = 1_800_000_000_000;
  const owners = Array.from({ length: maxOwners }, (_, i) => {
    const seed = sha256(utf8.encode(`owner-${i}`));
    return {
      seed,
      pub: ed25519.getPublicKey(seed),
      noise: sha256(utf8.encode(`noise:owner-${i}`)),
    };
  });
  const network = networkID(owners[0]!.pub);
  const envelopes: Uint8Array[] = [];
  for (let i = 0; i < maxRecords; i++) {
    const owner = i < maxOwners;
    const subject = owners[i % maxOwners]!;
    const signer = owners[owner ? 0 : Math.floor((i - maxOwners) / 64)]!;
    const payload = toBinary(
      RecordPayloadSchema,
      create(RecordPayloadSchema, {
        kind: owner ? RecordKind.OWNER_ADD : RecordKind.MEMBER,
        seq: BigInt(now + i + 1),
        subjectNoiseKey: owner
          ? subject.noise
          : sha256(utf8.encode(`noise:phone-${(i - maxOwners) % 64}`)),
        ...(owner ? { subjectSigningKey: subject.pub } : { expiresMs: BigInt(now + 3_600_000) }),
        name: owner ? `owner-${i}` : `phone-${(i - maxOwners) % 64}`,
      }),
    );
    const message = concatBytes(
      utf8.encode("keywire roster v1\x00"),
      Uint8Array.of(1),
      network,
      payload,
    );
    envelopes.push(
      concatBytes(Uint8Array.of(1), signer.pub, ed25519.sign(message, signer.seed), payload),
    );
  }
  const s = Roster.open(network, [], now);
  const start = performance.now();
  for (let i = 0; i < envelopes.length; i += maxBatch) {
    const result = s.apply(envelopes.slice(i, i + maxBatch), now);
    expect(result.error).toBeUndefined();
    expect(result.results.every((r) => r.accepted)).toBe(true);
  }
  const elapsed = performance.now() - start;
  const ua = navigator.userAgent;
  const name = /Firefox/.test(ua)
    ? "firefox"
    : /Chrome/.test(ua)
      ? "chromium"
      : /Safari/.test(ua)
        ? "webkit"
        : "node";
  console.log(`PERF ${name} roster apply 2048 records ${elapsed.toFixed(1)} ms`);
  expect(s.records()).toHaveLength(maxRecords);
  const restored = Roster.open(network, s.records().reverse(), now);
  expect(restored.records()).toEqual(s.records());
  expect(restored.digests()).toEqual(s.digests());
});
