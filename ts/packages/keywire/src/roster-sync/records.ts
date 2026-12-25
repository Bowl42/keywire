import { create, toBinary } from "@bufbuild/protobuf";
import { bytesToHex } from "@noble/hashes/utils.js";
import {
  RosterRecordsSchema,
  type RosterSummary,
  RosterSummarySchema,
} from "../gen/keywire/v1/sync_pb.ts";
import { SERVICE_DIGESTS_SIZE } from "../roster/digest.ts";
import type { Roster } from "../roster/state.ts";
import { frameLimit, type RosterFrames, recordLimit } from "./frame.ts";

// BATCH_SIZE bounds the records of one batch.
const BATCH_SIZE = 60;

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return a.length - b.length;
}

// summary is what roster holds, by signer; services adds the digests of the
// records services sign, for a peer that reads them.
export function summary(roster: Roster, services = false): RosterSummary {
  const digests = services ? roster.serviceDigests() : new Uint8Array(0);
  return create(RosterSummarySchema, {
    signers: roster.digests().map((d) => ({ ...d, maxSeq: BigInt(d.maxSeq) })),
    ...(digests.some((b) => b !== 0) && { serviceDigests: digests }),
  });
}

export async function readSummary(frames: RosterFrames): Promise<RosterSummary> {
  const message = await frames.read(RosterSummarySchema);
  if (message.signers.length > 32) throw new Error("keywire: too many roster signers");
  // One digest a signer, in ascending order of signers.
  message.signers.forEach((d, i) => {
    if (
      d.signer.length !== 32 ||
      d.digest.length !== 32 ||
      d.maxSeq === 0n ||
      (i > 0 && compareBytes(message.signers[i - 1]!.signer, d.signer) >= 0)
    )
      throw new Error("keywire: invalid roster summary");
  });
  // The digests of the records services sign are whole, and left out when
  // there are none.
  const services = message.serviceDigests;
  if (
    services.length !== 0 &&
    (services.length !== SERVICE_DIGESTS_SIZE || services.every((b) => b === 0))
  )
    throw new Error("keywire: invalid roster summary");
  return message;
}

// differingRecords are the records whose digests are not in remote, those
// services sign only with services.
export function differingRecords(
  roster: Roster,
  remote: RosterSummary,
  services = false,
): Uint8Array[] {
  const signers = new Set<string>();
  for (const d of summary(roster).signers) {
    if (
      !remote.signers.some(
        (r) =>
          bytesToHex(r.signer) === bytesToHex(d.signer) &&
          r.maxSeq === d.maxSeq &&
          bytesToHex(r.digest) === bytesToHex(d.digest),
      )
    )
      signers.add(bytesToHex(d.signer));
  }
  const records = roster.records().filter((env) => signers.has(bytesToHex(env.subarray(1, 33))));
  if (!services) return records;
  const digests = remote.serviceDigests.length
    ? remote.serviceDigests
    : new Uint8Array(SERVICE_DIGESTS_SIZE);
  return [...records, ...roster.serviceRecords(digests)];
}

export async function readRecords(frames: RosterFrames): Promise<Uint8Array[]> {
  const records: Uint8Array[] = [];
  for (;;) {
    const batch = await frames.read(RosterRecordsSchema);
    // A batch holds at most BATCH_SIZE records, and one that says more
    // follow holds at least one.
    if (
      batch.records.length > BATCH_SIZE ||
      (batch.more && batch.records.length === 0) ||
      batch.records.length > recordLimit - records.length
    )
      throw new Error("keywire: invalid roster records");
    records.push(...batch.records);
    if (!batch.more) return records;
  }
}

export async function writeRecords(frames: RosterFrames, records: Uint8Array[]): Promise<void> {
  if (records.length > recordLimit) throw new Error("keywire: too many roster records");
  let off = 0;
  do {
    let n = Math.min(BATCH_SIZE, records.length - off);
    const batch = create(RosterRecordsSchema, {
      records: records.slice(off, off + n),
      more: off + n < records.length,
    });
    while (toBinary(RosterRecordsSchema, batch).length > frameLimit && n > 0) {
      n--;
      batch.records = records.slice(off, off + n);
      batch.more = true;
    }
    if (n === 0 && off < records.length)
      throw new Error("keywire: roster record exceeds frame limit");
    await frames.write(RosterRecordsSchema, batch);
    off += n;
  } while (off < records.length);
}
