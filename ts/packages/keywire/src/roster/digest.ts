import { sha256 } from "@noble/hashes/sha2.js";
import { hexToBytes } from "@noble/hashes/utils.js";
import type { Record } from "./envelope.ts";
import { compare } from "./order.ts";
import type { SignerDigest } from "./types.ts";

export function digests(records: Record[]): SignerDigest[] {
  const bySigner = new Map<string, Record[]>();
  for (const r of records) {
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
