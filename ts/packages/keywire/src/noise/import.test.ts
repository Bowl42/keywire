import { afterEach, describe, expect, it, vi } from "vitest";
import { dh, generateKeypair } from "./crypto.ts";
import { importKeypair } from "./import.ts";
import { backends, useBackend } from "./testutil.ts";

afterEach(() => vi.restoreAllMocks());

async function exported() {
  const kp = (await crypto.subtle.generateKey({ name: "X25519" }, true, [
    "deriveBits",
  ])) as CryptoKeyPair;
  return {
    pkcs8: new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey)),
    publicKey: new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey)),
  };
}

describe.each(backends)("%s", (_name, backend) => {
  useBackend(backend);

  describe("importKeypair", () => {
    it("uses the imported identity", async () => {
      const source = await exported();
      const imports = vi.spyOn(crypto.subtle, "importKey");
      const keypair = await importKeypair(source.pkcs8, source.publicKey);
      const peer = await generateKeypair();
      expect(keypair.publicKey).toEqual(source.publicKey);
      if (_name === "WebCrypto") {
        const key = (await imports.mock.results[0]!.value) as CryptoKey;
        expect(key.extractable).toBe(false);
        await expect(crypto.subtle.exportKey("pkcs8", key)).rejects.toThrow();
      }
      imports.mockRestore();
      expect(await dh(keypair.privateKey, peer.publicKey)).toEqual(
        await dh(peer.privateKey, source.publicKey),
      );
    });

    it("rejects invalid PKCS #8 and mismatched public keys", async () => {
      const source = await exported();
      await expect(importKeypair(new Uint8Array(48), source.publicKey)).rejects.toThrow();
      await expect(importKeypair(source.pkcs8, new Uint8Array(31))).rejects.toThrow();
      const other = await generateKeypair();
      await expect(importKeypair(source.pkcs8, other.publicKey)).rejects.toThrow("mismatch");
    });

    it.runIf(_name === "noble")("requires the exact X25519 PKCS #8 encoding", async () => {
      const source = await exported();
      for (let i = 0; i < 16; i++) {
        const bad = source.pkcs8.slice();
        bad[i]! ^= 1;
        await expect(importKeypair(bad, source.publicKey)).rejects.toThrow(/PKCS #8/);
      }
      for (const length of [0, 16, 47, 49]) {
        const bad = new Uint8Array(length);
        bad.set(source.pkcs8.subarray(0, length));
        await expect(importKeypair(bad, source.publicKey)).rejects.toThrow(/PKCS #8/);
      }
    });
  });
});
