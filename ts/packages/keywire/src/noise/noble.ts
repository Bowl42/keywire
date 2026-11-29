import { gcm } from "@noble/ciphers/aes.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import type { Backend, Bytes, Keypair, PrivateKey } from "./backend.ts";
import { decodePkcs8 } from "./pkcs8.ts";

function privateKey(raw: Bytes): PrivateKey {
  return { dh: async (publicKey) => new Uint8Array(x25519.getSharedSecret(raw, publicKey)) };
}

function keypair(raw: Bytes): Keypair {
  return { privateKey: privateKey(raw), publicKey: new Uint8Array(x25519.getPublicKey(raw)) };
}

export const noble: Backend = {
  async generateKeypair() {
    return keypair(globalThis.crypto.getRandomValues(new Uint8Array(32)));
  },
  async importPkcs8(pkcs8) {
    return privateKey(decodePkcs8(pkcs8));
  },
  async hash(data) {
    return new Uint8Array(sha256(data));
  },
  async hmac(key, data) {
    return new Uint8Array(hmac(sha256, key, data));
  },
  async importCipherKey(key) {
    if (key.length !== 32) throw new Error("noise: bad cipher key length");
    const raw = new Uint8Array(key);
    return {
      seal: async (iv, ad, plaintext) => new Uint8Array(gcm(raw, iv, ad).encrypt(plaintext)),
      open: async (iv, ad, ciphertext) => new Uint8Array(gcm(raw, iv, ad).decrypt(ciphertext)),
    };
  },
  async generateSealedKeypair() {
    const raw = globalThis.crypto.getRandomValues(new Uint8Array(32));
    const kp = keypair(raw);
    return {
      keypair: kp,
      // On insecure pages the private key is stored in the clear in IndexedDB.
      sealed: {
        kind: "raw-v1",
        privateKey: new Uint8Array(raw),
        publicKey: new Uint8Array(kp.publicKey),
      },
    };
  },
  async openWrappedKeypair() {
    throw new Error("noise: wrapped keypair requires WebCrypto (crypto.subtle)");
  },
};
