import type { Backend } from "./backend.ts";
import { getBackend } from "./backends.ts";
import { CipherState } from "./cipher.ts";
import { type Bytes, concat, hkdf } from "./crypto.ts";

export class SymmetricState {
  ck: Bytes;
  h: Bytes;
  cs = CipherState.empty();

  private constructor(
    h: Bytes,
    readonly backend: Backend,
  ) {
    this.ck = h;
    this.h = h;
  }

  static async create(
    protocolName: string,
    backend: Backend = getBackend(),
  ): Promise<SymmetricState> {
    const name = new TextEncoder().encode(protocolName);
    if (name.length <= 32) {
      const h = new Uint8Array(32);
      h.set(name);
      return new SymmetricState(h, backend);
    }
    return new SymmetricState(await backend.hash(name), backend);
  }

  async mixKey(ikm: Bytes): Promise<void> {
    const [ck, k] = (await hkdf(this.ck, ikm, 2, this.backend)) as [Bytes, Bytes];
    this.ck = ck;
    this.cs = await CipherState.fromKey(k, this.backend);
  }

  async mixHash(data: Bytes): Promise<void> {
    this.h = await this.backend.hash(concat(this.h, data));
  }

  async mixKeyAndHash(ikm: Bytes): Promise<void> {
    const [ck, h, k] = (await hkdf(this.ck, ikm, 3, this.backend)) as [Bytes, Bytes, Bytes];
    this.ck = ck;
    await this.mixHash(h);
    this.cs = await CipherState.fromKey(k, this.backend);
  }

  async encryptAndHash(plaintext: Bytes): Promise<Bytes> {
    const ct = await this.cs.encryptWithAd(this.h, plaintext);
    await this.mixHash(ct);
    return ct;
  }

  async decryptAndHash(ciphertext: Bytes): Promise<Bytes> {
    const pt = await this.cs.decryptWithAd(this.h, ciphertext);
    await this.mixHash(ciphertext);
    return pt;
  }

  // split makes the transport ciphers; keep lets them be saved.
  async split(keep = false): Promise<[CipherState, CipherState]> {
    const [k1, k2] = (await hkdf(this.ck, new Uint8Array(0), 2, this.backend)) as [Bytes, Bytes];
    return [
      await CipherState.fromKey(k1, this.backend, keep),
      await CipherState.fromKey(k2, this.backend, keep),
    ];
  }
}
