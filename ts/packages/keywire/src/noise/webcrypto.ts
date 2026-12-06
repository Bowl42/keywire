import type { Backend, PrivateKey } from "./backend.ts";
import { noble } from "./noble.ts";
import type { WrappedKeypair } from "./sealed.ts";
import { webcryptoNoble } from "./webcrypto-noble.ts";

// WebKit on Linux (GTK and WPE, whose WebCrypto is libgcrypt) refuses an
// X25519 private key whose first byte is zero: importKey fails with DataError,
// and generateKey, which draws such a key once in 256, with OperationError.
// Generation draws again, at most this many times in all; the keys it skips
// are 1/256 of the key space. Import falls back to noble: the caller holds the
// raw key already, so nothing is lost by keeping it in JavaScript.
export const X25519_GENERATE_ATTEMPTS = 8;

function errorName(error: unknown): string | undefined {
  return typeof error === "object" && error !== null && "name" in error
    ? String(error.name)
    : undefined;
}

export function webcrypto(subtle: SubtleCrypto): Backend {
  async function generateX25519(extractable: boolean): Promise<CryptoKeyPair> {
    for (let attempt = 1; ; attempt++) {
      try {
        return (await subtle.generateKey({ name: "X25519" }, extractable, [
          "deriveBits",
        ])) as CryptoKeyPair;
      } catch (error) {
        if (errorName(error) !== "OperationError" || attempt >= X25519_GENERATE_ATTEMPTS) {
          throw error;
        }
      }
    }
  }

  function privateKey(key: CryptoKey): PrivateKey {
    return {
      async dh(publicKey) {
        const pub = await subtle.importKey("raw", publicKey, { name: "X25519" }, false, []);
        return new Uint8Array(await subtle.deriveBits({ name: "X25519", public: pub }, key, 256));
      },
    };
  }

  async function openWrappedKeypair(s: WrappedKeypair) {
    try {
      const key = await subtle.unwrapKey(
        "pkcs8",
        s.privateKey,
        s.key,
        { name: "AES-GCM", iv: s.iv },
        { name: "X25519" },
        false,
        ["deriveBits"],
      );
      return { privateKey: privateKey(key), publicKey: s.publicKey };
    } catch (error) {
      // A fallback writer can produce the zero-first-byte key WebKit refuses.
      if (errorName(error) !== "DataError") throw error;
      return webcryptoNoble(subtle, noble).openWrappedKeypair(s);
    }
  }

  return {
    async generateKeypair() {
      const k = await generateX25519(false);
      return {
        privateKey: privateKey(k.privateKey),
        publicKey: new Uint8Array(await subtle.exportKey("raw", k.publicKey)),
      };
    },
    async importPkcs8(pkcs8) {
      try {
        return privateKey(
          await subtle.importKey("pkcs8", pkcs8, { name: "X25519" }, false, ["deriveBits"]),
        );
      } catch (error) {
        // noble checks the encoding itself and accepts every well-formed key.
        if (errorName(error) !== "DataError") throw error;
        return noble.importPkcs8(pkcs8);
      }
    },
    async hash(data) {
      return new Uint8Array(await subtle.digest("SHA-256", data));
    },
    async hmac(key, data) {
      const k = await subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, [
        "sign",
      ]);
      return new Uint8Array(await subtle.sign("HMAC", k, data));
    },
    async importCipherKey(key) {
      const k = await subtle.importKey("raw", key, { name: "AES-GCM" }, false, [
        "encrypt",
        "decrypt",
      ]);
      return {
        seal: async (iv, ad, plaintext) =>
          new Uint8Array(
            await subtle.encrypt({ name: "AES-GCM", iv, additionalData: ad }, k, plaintext),
          ),
        open: async (iv, ad, ciphertext) =>
          new Uint8Array(
            await subtle.decrypt({ name: "AES-GCM", iv, additionalData: ad }, k, ciphertext),
          ),
      };
    },
    async generateSealedKeypair() {
      const k = await generateX25519(true);
      const key = await subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
        "wrapKey",
        "unwrapKey",
      ]);
      const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
      const sealed: WrappedKeypair = {
        kind: "wrapped-v1",
        key,
        iv,
        privateKey: new Uint8Array(
          await subtle.wrapKey("pkcs8", k.privateKey, key, { name: "AES-GCM", iv }),
        ),
        publicKey: new Uint8Array(await subtle.exportKey("raw", k.publicKey)),
      };
      return { keypair: await openWrappedKeypair(sealed), sealed };
    },
    openWrappedKeypair,
  };
}
