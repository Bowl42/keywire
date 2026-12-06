import { getBackend } from "./backends.ts";
import type { Bytes, Keypair } from "./crypto.ts";
import { importKeypair } from "./import.ts";
import { encodePkcs8 } from "./pkcs8.ts";

// WebKit loses an X25519 CryptoKey put in IndexedDB, so WebCrypto records
// wrap PKCS #8 under a non-extractable AES-GCM key that WebKit keeps.
export interface WrappedKeypair {
  kind: "wrapped-v1";
  key: CryptoKey;
  iv: Bytes;
  privateKey: Bytes;
  publicKey: Bytes;
}

// Pages without crypto.subtle (plain HTTP on the local network) cannot make
// a non-extractable key, so their record keeps the private key in the clear
// in IndexedDB. Either backend opens it; wrapped records require WebCrypto
// AES-GCM but do not require WebCrypto X25519 support.
interface RawKeypair {
  kind: "raw-v1";
  privateKey: Bytes;
  publicKey: Bytes;
}

// Both record kinds are structured-cloneable for IndexedDB.
export type SealedKeypair = WrappedKeypair | RawKeypair;

export function generateSealedKeypair(): Promise<{
  keypair: Keypair;
  sealed: SealedKeypair;
}> {
  return getBackend().generateSealedKeypair();
}

// The fixed sizes of a sealed keypair's fields: a 32-byte X25519 private
// and public key; wrapped, a 12-byte AES-GCM IV and the 48-byte PKCS #8
// with its 16-byte tag.
const KEY_SIZE = 32;
const IV_SIZE = 12;
const WRAPPED_KEY_SIZE = 48 + 16;

// isSealedKeypair reports whether s has the shape and the fixed sizes a
// SealedKeypair has; it reads only lengths and kinds.
export function isSealedKeypair(s: unknown): s is SealedKeypair {
  const k = s as Partial<WrappedKeypair> | Partial<RawKeypair> | undefined;
  const sized = (b: unknown, n: number) => b instanceof Uint8Array && b.length === n;
  if (!k || !sized(k.publicKey, KEY_SIZE)) return false;
  if (k.kind === "raw-v1") return sized(k.privateKey, KEY_SIZE);
  return (
    k.kind === "wrapped-v1" &&
    sized(k.privateKey, WRAPPED_KEY_SIZE) &&
    sized((k as Partial<WrappedKeypair>).iv, IV_SIZE) &&
    typeof (k as Partial<WrappedKeypair>).key === "object" &&
    (k as Partial<WrappedKeypair>).key !== null
  );
}

export async function openKeypair(s: SealedKeypair): Promise<Keypair> {
  // The kind and sizes are checked before anything is copied or unwrapped.
  if (s?.kind !== "raw-v1" && s?.kind !== "wrapped-v1")
    throw new Error("noise: unknown sealed keypair kind");
  if (!isSealedKeypair(s)) throw new Error("noise: not a sealed keypair keywire keeps");
  if (s.kind === "raw-v1") return importKeypair(encodePkcs8(s.privateKey), s.publicKey);
  if (s.kind === "wrapped-v1") return getBackend().openWrappedKeypair(s);
  throw new Error("noise: unknown sealed keypair kind");
}
