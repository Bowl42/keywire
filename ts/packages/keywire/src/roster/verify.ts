import { ed25519 } from "@noble/curves/ed25519.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes } from "@noble/hashes/utils.js";
import { resolveDomain } from "../domain.ts";
import { version } from "./limits.ts";

const fieldPrime = hexToBytes("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
const scalarOrder = hexToBytes("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
const smallOrderKeys = new Set([
  "0100000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000080",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
]);

function lessLE(a: Uint8Array, b: Uint8Array): boolean {
  for (let i = 31; i >= 0; i--) {
    if (a[i] !== b[i]) return a[i]! < b[i]!;
  }
  return false;
}

export function validSigningKey(key: Uint8Array): boolean {
  const y = key.slice();
  y[31] = y[31]! & 0x7f;
  return lessLE(y, fieldPrime) && !smallOrderKeys.has(bytesToHex(key));
}

export function verify(
  signer: Uint8Array,
  signature: Uint8Array,
  network: Uint8Array,
  payload: Uint8Array,
  domain?: string,
  ver: number = version,
): boolean {
  const message = concatBytes(
    new TextEncoder().encode(`${resolveDomain(domain)} roster v1\x00`),
    Uint8Array.of(ver),
    network,
    payload,
  );
  return verifyBytes(signer, signature, message);
}

export function verifyBytes(
  signer: Uint8Array,
  signature: Uint8Array,
  message: Uint8Array,
): boolean {
  if (signer.length !== 32 || signature.length !== 64 || !validSigningKey(signer)) return false;
  if (!lessLE(signature.subarray(32), scalarOrder)) return false;
  // Go checks the cofactorless equation [S]B - [k]A == R by comparing encodings;
  // Noble's verify checks only the cofactored one, so evaluate Go's directly on
  // Noble's points. Strict decoding rejects what zip215:false would.
  let a: InstanceType<typeof ed25519.Point>;
  try {
    a = ed25519.Point.fromBytes(signer, false);
  } catch {
    return false;
  }
  const s = littleInt(signature.subarray(32));
  const k =
    littleInt(sha512(concatBytes(signature.subarray(0, 32), signer, message))) %
    ed25519.Point.Fn.ORDER;
  const r = ed25519.Point.BASE.multiplyUnsafe(s).subtract(a.multiplyUnsafe(k));
  return bytesToHex(r.toBytes()) === bytesToHex(signature.subarray(0, 32));
}

function littleInt(b: Uint8Array): bigint {
  let n = 0n;
  for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]!);
  return n;
}
