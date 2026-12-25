import { sha256 } from "@noble/hashes/sha2.js";
import { hexToBytes } from "@noble/hashes/utils.js";
import type { Record } from "./envelope.ts";
import { serviceBuckets } from "./limits.ts";
import { compare } from "./order.ts";
import type { SignerDigest } from "./types.ts";

// digests are the digests of the records of each ever-owner.
export function digests(records: Record[], ever: Set<string>): SignerDigest[] {
  const bySigner = new Map<string, Record[]>();
  for (const r of records) {
    if (!ever.has(r.signer)) continue;
    const group = bySigner.get(r.signer) ?? [];
    group.push(r);
    bySigner.set(r.signer, group);
  }
  const result: SignerDigest[] = [];
  for (const signer of [...bySigner.keys()].sort(compare)) {
    const h = sha256.create();
    let maxSeq = 0;
    for (const r of bySigner.get(signer)!) {
      maxSeq = Math.max(maxSeq, r.p.seq);
      h.update(hexToBytes(r.id));
    }
    result.push({ signer: hexToBytes(signer), maxSeq, digest: h.digest() });
  }
  return result;
}

// SERVICE_DIGESTS_SIZE is the size of what serviceDigests returns.
export const SERVICE_DIGESTS_SIZE = serviceBuckets * 32;

// serviceBucket is the bucket of the records of a service signing with
// signer, in hex.
export function serviceBucket(signer: string): number {
  return Number.parseInt(signer.slice(0, 2), 16) % serviceBuckets;
}

// serviceDigests are the digests of the records services sign, one bucket
// after another: SHA-256 of the ascending record ids, or zero for none
// (Go: State.ServiceDigests).
export function serviceDigests(records: Record[], ever: Set<string>): Uint8Array<ArrayBuffer> {
  const hashes = new Map<number, ReturnType<typeof sha256.create>>();
  for (const r of records) {
    if (ever.has(r.signer)) continue;
    const bucket = serviceBucket(r.signer);
    const h = hashes.get(bucket) ?? sha256.create();
    h.update(hexToBytes(r.id));
    hashes.set(bucket, h);
  }
  const out = new Uint8Array(SERVICE_DIGESTS_SIZE);
  for (const [bucket, h] of hashes) out.set(h.digest(), bucket * 32);
  return out;
}
