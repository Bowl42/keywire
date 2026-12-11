import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes } from "@noble/hashes/utils.js";
import { resolveDomain } from "../domain.ts";
import { fail } from "./errors.ts";
import {
  envelopeHeaderSize,
  maxEnvelopeSize,
  minEnvelopeSize,
  version,
  version2,
} from "./limits.ts";
import { type Payload, scan } from "./scan.ts";
import { validSigningKey, verify } from "./verify.ts";

export function networkID(genesisPub: Uint8Array, domain?: string): Uint8Array {
  if (genesisPub.length !== 32)
    throw new RangeError("keywire: genesis signing key must be 32 bytes");
  return sha256(
    concatBytes(new TextEncoder().encode(`${resolveDomain(domain)} network v1\x00`), genesisPub),
  );
}

export interface Record {
  id: string;
  signer: string;
  noise: string;
  signing: string;
  envelope: Uint8Array;
  p: Payload;
}

export function parse(envelope: Uint8Array, network: Uint8Array, domain?: string): Record {
  if (envelope.length < minEnvelopeSize || envelope.length > maxEnvelopeSize) fail("size");
  const ver = envelope[0]!;
  if (ver !== version && ver !== version2) fail("version");
  const signer = envelope.subarray(1, 33);
  if (!validSigningKey(signer)) fail("signer_key");
  if (
    !verify(
      signer,
      envelope.subarray(33, 97),
      network,
      envelope.subarray(envelopeHeaderSize),
      domain,
      ver,
    )
  ) {
    fail("signature");
  }
  envelope = envelope.slice();
  const p = scan(envelope.subarray(envelopeHeaderSize), ver);
  return {
    id: bytesToHex(sha256(envelope)),
    signer: bytesToHex(signer),
    noise: bytesToHex(p.subjectNoiseKey),
    signing: bytesToHex(p.subjectSigningKey),
    envelope,
    p,
  };
}
