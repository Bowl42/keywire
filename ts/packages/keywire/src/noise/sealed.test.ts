import { afterEach, describe, expect, it, vi } from "vitest";
import { dh, generateKeypair } from "./crypto.ts";
import { noble } from "./noble.ts";
import { generateSealedKeypair, openKeypair, type SealedKeypair } from "./sealed.ts";
import { backends, useBackend } from "./testutil.ts";

afterEach(() => vi.restoreAllMocks());

async function store<T>(value: T): Promise<T> {
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const q = indexedDB.open(`sealed-${Math.random()}`, 1);
    q.onupgradeneeded = () => q.result.createObjectStore("s");
    q.onsuccess = () => resolve(q.result);
    q.onerror = () => reject(q.error);
  });
  await new Promise((resolve, reject) => {
    const tx = db.transaction("s", "readwrite");
    tx.objectStore("s").put(value, "k");
    tx.oncomplete = resolve;
    tx.onabort = () => reject(tx.error);
  });
  return new Promise((resolve, reject) => {
    const g = db.transaction("s").objectStore("s").get("k");
    g.onsuccess = () => resolve(g.result);
    g.onerror = () => reject(g.error);
  });
}

describe.each(backends)("%s", (_name, backend) => {
  useBackend(backend);

  describe("sealed keypair", () => {
    it.runIf(typeof indexedDB !== "undefined")(
      "comes back from IndexedDB the same key, in every browser",
      async () => {
        const { keypair, sealed } = await generateSealedKeypair();
        const back = await openKeypair(await store<SealedKeypair>(sealed));
        const peer = await generateKeypair();
        expect(back.publicKey).toEqual(keypair.publicKey);
        expect(await dh(back.privateKey, peer.publicKey)).toEqual(
          await dh(peer.privateKey, keypair.publicKey),
        );
      },
    );

    it.runIf(_name === "WebCrypto")("keeps its private key from being exported", async () => {
      const unwrap = vi.spyOn(crypto.subtle, "unwrapKey");
      const { sealed } = await generateSealedKeypair();
      const key = await unwrap.mock.results[0]!.value;
      unwrap.mockRestore();
      if (sealed.kind === "raw-v1") throw new Error("expected wrapped record");
      expect(key.extractable).toBe(false);
      expect(sealed.key.extractable).toBe(false);
      await expect(crypto.subtle.exportKey("pkcs8", key)).rejects.toThrow();
    });

    it("opens a structured clone as the same identity", async () => {
      const { keypair, sealed } = await generateSealedKeypair();
      const back = await openKeypair(structuredClone(sealed));
      const peer = await generateKeypair();
      expect(back.publicKey).toEqual(keypair.publicKey);
      expect(await dh(back.privateKey, peer.publicKey)).toEqual(
        await dh(peer.privateKey, keypair.publicKey),
      );
    });

    it("opens a raw record with either backend", async () => {
      const { keypair, sealed } = await noble.generateSealedKeypair();
      expect(sealed.kind).toBe("raw-v1");
      expect(sealed.privateKey).toHaveLength(32);
      const record =
        typeof indexedDB === "undefined" ? structuredClone(sealed) : await store(sealed);
      const back = await openKeypair(record);
      const peer = await generateKeypair();
      expect(back.publicKey).toEqual(keypair.publicKey);
      expect(await dh(back.privateKey, peer.publicKey)).toEqual(
        await dh(peer.privateKey, keypair.publicKey),
      );
    });

    it("rejects corrupt raw records", async () => {
      const { sealed } = await noble.generateSealedKeypair();
      await expect(openKeypair({ ...sealed, privateKey: new Uint8Array(31) })).rejects.toThrow(
        /not a sealed keypair/,
      );
      await expect(openKeypair({ ...sealed, publicKey: new Uint8Array(31) })).rejects.toThrow(
        /not a sealed keypair/,
      );
      const peer = await generateKeypair();
      await expect(openKeypair({ ...sealed, publicKey: peer.publicKey })).rejects.toThrow(
        /mismatch/,
      );
      await expect(
        openKeypair({ ...sealed, kind: "raw-v2" } as unknown as SealedKeypair),
      ).rejects.toThrow(/unknown sealed keypair kind/);
    });

    it("opens wrapped records only with WebCrypto, and no record of unknown kind", async () => {
      const { sealed } = await backends[0][1].generateSealedKeypair();
      if (sealed.kind !== "wrapped-v1") throw new Error("expected wrapped record");
      if (_name === "noble") {
        await expect(openKeypair(structuredClone(sealed))).rejects.toThrow(
          "wrapped keypair requires WebCrypto (crypto.subtle)",
        );
      } else {
        const keypair = await openKeypair(structuredClone(sealed));
        const peer = await generateKeypair();
        expect(await dh(keypair.privateKey, peer.publicKey)).toEqual(
          await dh(peer.privateKey, sealed.publicKey),
        );
        const bad = structuredClone(sealed);
        bad.privateKey[0]! ^= 1;
        await expect(openKeypair(bad)).rejects.toThrow();
      }
      const { kind: _, ...unmarked } = structuredClone(sealed);
      await expect(openKeypair(unmarked as never)).rejects.toThrow("unknown sealed keypair kind");
    });
  });
});
