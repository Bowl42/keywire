import type { Backend, CipherKey } from "./backend.ts";
import { getBackend } from "./backends.ts";
import { type Bytes, open, seal, TAGLEN } from "./crypto.ts";

export const MAX_MESSAGE = 65535;

// 2^64 - 1 is reserved by the Noise spec.
const MAX_NONCE = 2n ** 64n - 1n;

// SavedCipher is a cipher's key and next nonce, from which it goes on.
export interface SavedCipher {
  key: Bytes;
  n: bigint;
}

export class CipherState {
  #key: CipherKey | undefined;
  // raw is the key's bytes, kept only for a cipher that may be saved.
  #raw: Bytes | undefined;
  #n = 0n;
  #failed = false;

  private constructor(key: CipherKey | undefined, raw?: Bytes, n = 0n) {
    this.#key = key;
    this.#raw = raw;
    this.#n = n;
  }

  static empty(): CipherState {
    return new CipherState(undefined);
  }

  // fromKey makes a cipher of key k; keep lets it be saved.
  static async fromKey(
    k: Bytes,
    backend: Backend = getBackend(),
    keep = false,
  ): Promise<CipherState> {
    return new CipherState(await backend.importCipherKey(k), keep ? k.slice() : undefined);
  }

  static async restore(s: SavedCipher, backend: Backend = getBackend()): Promise<CipherState> {
    return new CipherState(await backend.importCipherKey(s.key), s.key.slice(), s.n);
  }

  // save returns what restore goes on from, for a cipher made to be kept
  // that has not failed.
  save(): SavedCipher {
    if (!this.#raw || this.#failed) throw new Error("noise: cipher cannot be saved");
    return { key: this.#raw.slice(), n: this.#n };
  }

  get hasKey(): boolean {
    return this.#key !== undefined;
  }

  // The nonce is taken before awaiting, so overlapping calls never reuse one.
  async encryptWithAd(ad: Bytes, plaintext: Bytes): Promise<Bytes> {
    if (plaintext.length + (this.#key ? TAGLEN : 0) > MAX_MESSAGE)
      throw new Error("noise: message exceeds limit");
    if (!this.#key) return plaintext;
    return seal(this.#key, this.#take(), ad, plaintext);
  }

  // A failed decryption leaves the cipher unusable: the stream is corrupt or
  // forged, and the session must end.
  async decryptWithAd(ad: Bytes, ciphertext: Bytes): Promise<Bytes> {
    if (ciphertext.length > MAX_MESSAGE) throw new Error("noise: message exceeds limit");
    if (!this.#key) return ciphertext;
    const n = this.#take();
    try {
      return await open(this.#key, n, ad, ciphertext);
    } catch {
      this.#failed = true;
      throw new Error("noise: decryption failed");
    }
  }

  #take(): bigint {
    if (this.#failed) throw new Error("noise: cipher failed earlier");
    if (this.#n >= MAX_NONCE) throw new Error("noise: nonce exhausted");
    return this.#n++;
  }
}
