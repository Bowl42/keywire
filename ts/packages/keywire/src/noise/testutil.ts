import { x25519 } from "@noble/curves/ed25519.js";
import { afterEach, beforeEach } from "vitest";
import type { Backend } from "./backend.ts";
import { getBackend, setBackendForTest } from "./backends.ts";
import type { Bytes, Keypair } from "./crypto.ts";
import { noble } from "./noble.ts";
import { encodePkcs8 } from "./pkcs8.ts";
import { webcrypto } from "./webcrypto.ts";

export const backends = [
  ["WebCrypto", webcrypto(globalThis.crypto.subtle)],
  ["noble", noble],
] as const;

export function useBackend(backend: Backend): void {
  let restore: () => void;
  beforeEach(() => {
    restore = setBackendForTest(backend);
  });
  afterEach(() => restore());
}

// keypairFromPrivate imports a known private key, as test vectors require.
export async function keypairFromPrivate(raw: Bytes): Promise<Keypair> {
  return {
    privateKey: await getBackend().importPkcs8(encodePkcs8(raw)),
    publicKey: new Uint8Array(x25519.getPublicKey(raw)),
  };
}

export function fromHex(s: string): Bytes {
  return Uint8Array.from(s.match(/../g) ?? [], (b) => parseInt(b, 16));
}

export function toHex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}
