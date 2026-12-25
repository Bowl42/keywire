// Of two revokes of a key a roster keeps the one with the higher seq,
// whichever has the lower record id or came first, and also if an owner
// since removed signed the other (Go: revoke_test.go).
import { ed25519 } from "@noble/curves/ed25519.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { describe, expect, test } from "vitest";
import { RecordKind } from "../gen/keywire/v1/roster_pb.ts";
import { bytes, now, record } from "../guest/test-fixture.ts";
import { networkID, parse } from "./envelope.ts";
import { maxMemberLifetime, revokeRetention } from "./limits.ts";
import { Roster } from "./state.ts";

const [a, b, phone] = [bytes(1), bytes(2), bytes(9)];
const network = networkID(ed25519.getPublicKey(a)).slice();
const owner = (seed: Uint8Array) =>
  record(network, a, {
    kind: RecordKind.OWNER_ADD,
    subjectSigningKey: ed25519.getPublicKey(seed),
    subjectNoiseKey: ed25519.getPublicKey(seed),
    nodeId: seed.slice(0, 16),
    name: "Node",
  });
const removal = record(network, a, {
  kind: RecordKind.OWNER_REMOVE,
  subjectSigningKey: ed25519.getPublicKey(b),
});
const member = record(network, a, {
  kind: RecordKind.MEMBER,
  seq: BigInt(now),
  subjectNoiseKey: phone,
  expiresMs: BigInt(now + maxMemberLifetime),
  name: "Phone",
});
const revoke = (signer: Uint8Array, seq: number) =>
  record(network, signer, { kind: RecordKind.REVOKE, seq: BigInt(seq), subjectNoiseKey: phone });
const id = (env: Uint8Array) => parse(env, network).id;

const newer = revoke(a, now);
// b's revoke with a seq as low as there is, from 1 up, whose record id is
// lower than newer's, or higher.
function older(lower: boolean): Uint8Array {
  for (let seq = 1; seq < 10_000; seq++) {
    const env = revoke(b, seq);
    if (id(env) < id(newer) === lower) return env;
  }
  throw new Error("no revoke with such a record id");
}

const orders: [string, (old: Uint8Array) => Uint8Array[][]][] = [
  ["newer first", (old) => [[newer], [old]]],
  ["older first", (old) => [[old], [newer]]],
  ["together", (old) => [[newer, old]]],
];

describe.each([true, false])("an older revoke, its record id lower: %s", (lower) => {
  const old = older(lower);
  describe.each([false, true])("its signer removed: %s", (removed) => {
    // A roster without the member record is what a Node's guest roster is.
    describe.each([false, true])("the member record held: %s", (held) => {
      test.each(orders)("%s, replaces no newer one", (_, batches) => {
        const s = Roster.open(
          network,
          [owner(a), owner(b), ...(removed ? [removal] : []), ...(held ? [member] : [])],
          now,
        );
        const apply = (envs: Uint8Array[], at: number) => {
          const result = s.apply(envs, at);
          expect(result.error).toBeUndefined();
          expect(result.results.every((r) => r.accepted)).toBe(true);
        };
        for (const batch of batches(old)) apply(batch, now);
        const revokes = () =>
          s.records().filter((env) => parse(env, network).p.kind === RecordKind.REVOKE);
        const dropped = now + revokeRetention;
        for (const at of [now, now + maxMemberLifetime - 1, dropped - 1]) {
          apply([], at);
          expect.soft(revokes().map(bytesToHex)).toEqual([bytesToHex(newer)]);
          // The key comes with its member record, as a guest's does; one
          // long expired is refused.
          const judged = Roster.open(network, s.records(), at);
          expect(judged.apply([member], at).error).toBeUndefined();
          expect.soft(judged.admitted(phone, at)).toBeUndefined();
        }
        apply([], dropped);
        expect(revokes()).toEqual([]);
      });
    });
  });
});
