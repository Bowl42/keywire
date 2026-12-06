import type { Backend } from "./backend.ts";
import { noble } from "./noble.ts";
import { encodePkcs8 } from "./pkcs8.ts";
import type { WrappedKeypair } from "./sealed.ts";

// Retain WebCrypto for symmetric operations and storage protection even when
// X25519 is unavailable. Wrapping raw HMAC material preserves the existing
// AES-GCM-wrapped PKCS #8 wire format without importing an X25519 CryptoKey.
export function webcryptoNoble(subtle: SubtleCrypto, native: Backend): Backend {
  async function openWrappedKeypair(record: WrappedKeypair) {
    const material = await subtle.unwrapKey(
      "raw",
      record.privateKey,
      record.key,
      { name: "AES-GCM", iv: record.iv },
      { name: "HMAC", hash: "SHA-256" },
      true,
      ["sign"],
    );
    const pkcs8 = new Uint8Array(await subtle.exportKey("raw", material));
    try {
      return { privateKey: await noble.importPkcs8(pkcs8), publicKey: record.publicKey };
    } finally {
      pkcs8.fill(0);
    }
  }
  return {
    ...native,
    generateKeypair: noble.generateKeypair,
    importPkcs8: noble.importPkcs8,
    async generateSealedKeypair() {
      const { sealed: raw } = await noble.generateSealedKeypair();
      const pkcs8 = encodePkcs8(raw.privateKey);
      try {
        const material = await subtle.importKey(
          "raw",
          pkcs8,
          { name: "HMAC", hash: "SHA-256" },
          true,
          ["sign"],
        );
        const key = await subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
          "wrapKey",
          "unwrapKey",
        ]);
        const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
        const sealed: WrappedKeypair = {
          kind: "wrapped-v1",
          key,
          iv,
          publicKey: raw.publicKey,
          privateKey: new Uint8Array(
            await subtle.wrapKey("raw", material, key, { name: "AES-GCM", iv }),
          ),
        };
        return { keypair: await openWrappedKeypair(sealed), sealed };
      } finally {
        raw.privateKey.fill(0);
        pkcs8.fill(0);
      }
    },
    openWrappedKeypair,
  };
}
