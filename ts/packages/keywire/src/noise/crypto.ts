import type { Backend, Bytes, CipherKey, Keypair, PrivateKey } from "./backend.ts";
import { getBackend } from "./backends.ts";

export type { Bytes, Keypair } from "./backend.ts";

export const DHLEN = 32;
export const TAGLEN = 16;

export function generateKeypair(): Promise<Keypair> {
  return getBackend().generateKeypair();
}

export async function dh(privateKey: PrivateKey, publicKey: Bytes): Promise<Bytes> {
  if (publicKey.length !== DHLEN) throw new Error("noise: bad public key length");
  return privateKey.dh(publicKey);
}

export function hash(...parts: Bytes[]): Promise<Bytes> {
  return getBackend().hash(concat(...parts));
}

// Noise HKDF, built on HMAC because the input may be empty (Split), which
// WebCrypto's HKDF key import does not accept everywhere.
export async function hkdf(
  ck: Bytes,
  ikm: Bytes,
  outputs: 2 | 3,
  backend: Backend = getBackend(),
): Promise<Bytes[]> {
  const temp = await backend.hmac(ck, ikm);
  const out: Bytes[] = [];
  let prev: Bytes = new Uint8Array(0);
  for (let i = 1; i <= outputs; i++) {
    prev = await backend.hmac(temp, concat(prev, Uint8Array.of(i)));
    out.push(prev);
  }
  return out;
}

function nonce(n: bigint): Bytes {
  const iv = new Uint8Array(12);
  new DataView(iv.buffer).setBigUint64(4, n);
  return iv;
}

export function seal(k: CipherKey, n: bigint, ad: Bytes, plaintext: Bytes): Promise<Bytes> {
  return k.seal(nonce(n), ad, plaintext);
}

export function open(k: CipherKey, n: bigint, ad: Bytes, ciphertext: Bytes): Promise<Bytes> {
  return k.open(nonce(n), ad, ciphertext);
}

export function concat(...parts: Bytes[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}
