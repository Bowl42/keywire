import { bytesToHex, hexToBytes as h } from "@noble/hashes/utils.js";
import { describe, expect, test } from "vitest";
import vectors from "../../../../../testdata/vectors/guest/revocations.json";
import { GuestRevocationsSchema } from "../gen/keywire/v1/guest_pb.ts";
import { parse } from "../roster/envelope.ts";
import { RosterError } from "../roster/errors.ts";
import { revocationKind } from "../roster/revocations.ts";
import { Roster } from "../roster/state.ts";
import { decodeClosed } from "../strict-proto.ts";
import {
  encodeRevocations,
  maxRevocationBatch,
  maxRevocationFrame,
  revocationBatches,
} from "./revocations.ts";

describe("Go revocation set vectors", () => {
  for (const v of vectors.sets) {
    test(v.name, () => {
      const roster = Roster.open(h(v.network), v.records.map(h), v.now_ms);
      const set = roster.revocations();
      expect(set.map(bytesToHex)).toEqual(v.revocations);
      expect(revocationBatches(set).map((b) => bytesToHex(encodeRevocations(b)))).toEqual(
        v.batches,
      );
    });
  }
});

// judge runs a merge vector as a Node does (spec/guest.md): the message read
// as one batch, merged into a copy of the guest roster, refused whole on
// the first input not accepted; then the credentials judged against the
// guest roster in effect.
function judge(v: (typeof vectors.merges)[number]) {
  const network = h(v.network);
  const held = Roster.open(network, v.guest_roster.map(h), v.now_ms);
  let code = "";
  let records: Uint8Array[] = [];
  const message = h(v.message);
  try {
    if (message.length === 0 || message.length > maxRevocationFrame) throw new Error();
    records = decodeClosed(GuestRevocationsSchema, message, {
      most: () => maxRevocationBatch,
    }).records;
    if (!records.length || records.some((r) => r.length < 98 || r.length > 1536)) throw new Error();
  } catch {
    code = "decode";
  }
  let effect = held;
  if (!code) {
    const kinds = records.map((r) => {
      try {
        return revocationKind(parse(r, network).p.kind) ? "" : "kind";
      } catch (err) {
        if (err instanceof RosterError) return "";
        throw err;
      }
    });
    const copy = Roster.open(network, held.records(), v.now_ms);
    const result = copy.apply(records, v.now_ms);
    const failed = result.results.findIndex((r, i) => !r.accepted || kinds[i]);
    if (result.error) code = result.error;
    else if (failed >= 0) code = kinds[failed] || result.results[failed]!.code;
    else effect = copy;
  }
  const judged = Roster.open(network, effect.records(), v.now_ms);
  const remote = h(v.remote_static);
  const merged = judged.apply(v.credentials.map(h), v.now_ms);
  const member = judged.members(v.now_ms).find((m) => bytesToHex(m.noiseKey) === v.remote_static);
  const admitted =
    !merged.error &&
    merged.results.every((r) => r.accepted) &&
    judged.admitted(remote, v.now_ms)?.role === "member" &&
    member !== undefined &&
    member.expiresMs > v.now_ms;
  return { accepted: code === "", code, admitted };
}

describe("Go revocation merge vectors", () => {
  for (const v of vectors.merges) {
    test(v.name, () => {
      expect(judge(v)).toEqual({ accepted: v.accepted, code: v.code, admitted: v.admitted });
    });
  }
});
