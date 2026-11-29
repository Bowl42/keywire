import { ed25519 } from "@noble/curves/ed25519.js";
import { copyBytes } from "../bytes.ts";
import type { Bytes } from "../noise/crypto.ts";
import { type Signer, seedSigner } from "../roster/statement.ts";

// A signing key is kept sealed as the device keypair is (SealedKeypair):
// its 32-byte Ed25519 seed encrypted under a non-extractable AES-GCM key a
// browser keeps, or in the clear where there is no crypto.subtle. Either
// way it signs with @noble/curves, never WebCrypto's Ed25519.
export interface WrappedSigner {
  kind: "wrapped-v1";
  key: CryptoKey;
  iv: Bytes;
  seed: Bytes;
  publicKey: Bytes;
}

interface RawSigner {
  kind: "raw-v1";
  seed: Bytes;
  publicKey: Bytes;
}

// Both kinds are structured-cloneable for IndexedDB.
export type SealedSigner = WrappedSigner | RawSigner;

// The fixed sizes of a sealed signer's fields: a 32-byte public key and
// seed; wrapped, a 12-byte AES-GCM IV and the seed with its 16-byte tag.
const KEY_SIZE = 32;
const IV_SIZE = 12;
const WRAPPED_SEED_SIZE = KEY_SIZE + 16;

// isSealedSigner reports whether s has the shape and the fixed sizes a
// SealedSigner has; it reads only lengths and kinds.
export function isSealedSigner(s: unknown): s is SealedSigner {
  const k = s as Partial<WrappedSigner> | Partial<RawSigner> | undefined;
  const sized = (b: unknown, n: number) => b instanceof Uint8Array && b.length === n;
  if (!k || !sized(k.publicKey, KEY_SIZE)) return false;
  if (k.kind === "raw-v1") return sized(k.seed, KEY_SIZE);
  return (
    k.kind === "wrapped-v1" &&
    sized(k.seed, WRAPPED_SEED_SIZE) &&
    sized((k as Partial<WrappedSigner>).iv, IV_SIZE) &&
    typeof (k as Partial<WrappedSigner>).key === "object" &&
    (k as Partial<WrappedSigner>).key !== null
  );
}

// generateSealedSigner draws a signing key and seals it as kind says: the
// kind the device's keypair was sealed as.
export async function generateSealedSigner(
  kind: SealedSigner["kind"],
): Promise<{ signer: Signer; sealed: SealedSigner }> {
  const seed = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const publicKey = new Uint8Array(ed25519.getPublicKey(seed));
  try {
    if (kind === "raw-v1") {
      return { signer: seedSigner(seed), sealed: { kind, seed: copyBytes(seed), publicKey } };
    }
    const subtle = globalThis.crypto.subtle;
    const key = await subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
      "encrypt",
      "decrypt",
    ]);
    const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
    const sealed = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv }, key, seed));
    return { signer: seedSigner(seed), sealed: { kind, key, iv, seed: sealed, publicKey } };
  } finally {
    seed.fill(0);
  }
}

// openSigner opens a sealed signing key; it throws if the seed does not
// make the public key it was sealed with.
export async function openSigner(s: SealedSigner): Promise<Signer> {
  // The kind and sizes are checked before anything is copied or decrypted.
  if (s?.kind !== "raw-v1" && s?.kind !== "wrapped-v1")
    throw new Error("keywire: unknown sealed signer kind");
  if (!isSealedSigner(s)) throw new Error("keywire: not a sealed signing key keywire keeps");
  let seed: Uint8Array;
  if (s.kind === "raw-v1") seed = copyBytes(s.seed);
  else if (s.kind === "wrapped-v1")
    seed = new Uint8Array(
      await globalThis.crypto.subtle.decrypt({ name: "AES-GCM", iv: s.iv }, s.key, s.seed),
    );
  else throw new Error("keywire: unknown sealed signer kind");
  try {
    if (seed.length !== KEY_SIZE) throw new Error("keywire: a sealed signing seed is 32 bytes");
    const signer = seedSigner(seed);
    const pub = signer.publicKey;
    if (pub.length !== s.publicKey.length || pub.some((b, i) => b !== s.publicKey[i]))
      throw new Error("keywire: the sealed signing key does not match its public key");
    return signer;
  } finally {
    seed.fill(0);
  }
}
