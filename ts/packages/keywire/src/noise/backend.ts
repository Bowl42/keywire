import type { SealedKeypair, WrappedKeypair } from "./sealed.ts";

export type Bytes = Uint8Array<ArrayBuffer>;

// Handles expose operations, never the backend's private key material.
export interface PrivateKey {
  dh(publicKey: Bytes): Promise<Bytes>;
}

export interface Keypair {
  privateKey: PrivateKey;
  publicKey: Bytes;
}

export interface CipherKey {
  seal(iv: Bytes, ad: Bytes, plaintext: Bytes): Promise<Bytes>;
  open(iv: Bytes, ad: Bytes, ciphertext: Bytes): Promise<Bytes>;
}

export interface Backend {
  generateKeypair(): Promise<Keypair>;
  importPkcs8(pkcs8: Bytes): Promise<PrivateKey>;
  hash(data: Bytes): Promise<Bytes>;
  hmac(key: Bytes, data: Bytes): Promise<Bytes>;
  importCipherKey(key: Bytes): Promise<CipherKey>;
  generateSealedKeypair(): Promise<{ keypair: Keypair; sealed: SealedKeypair }>;
  openWrappedKeypair(sealed: WrappedKeypair): Promise<Keypair>;
}
