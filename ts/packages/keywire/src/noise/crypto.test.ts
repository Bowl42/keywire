import { describe, expect, test } from "vitest";
import { selectBackend } from "./backends.ts";
import { dh, generateKeypair } from "./crypto.ts";
import { noble } from "./noble.ts";
import { encodePkcs8 } from "./pkcs8.ts";
import { backends, useBackend } from "./testutil.ts";
import { webcrypto, X25519_GENERATE_ATTEMPTS } from "./webcrypto.ts";

// failing wraps the real subtle so that its first `times` calls of `method`
// reject with a DOMException named `name`.
function failing(method: "generateKey" | "importKey", name: string, times: number) {
  const subtle = globalThis.crypto.subtle;
  let calls = 0;
  const wrapped = new Proxy(subtle, {
    get(target, prop) {
      if (prop === method) {
        // biome-ignore lint/suspicious/noExplicitAny: forwards any overload
        return (...args: any[]) => {
          calls++;
          if (calls <= times) return Promise.reject(new DOMException("injected", name));
          // biome-ignore lint/suspicious/noExplicitAny: forwards any overload
          return (target[method] as any).apply(target, args);
        };
      }
      const value = Reflect.get(target, prop);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  return { backend: webcrypto(wrapped), calls: () => calls };
}

describe("WebCrypto refusing X25519 keys", () => {
  test("generation draws again after OperationError, a bounded number of times", async () => {
    const some = failing("generateKey", "OperationError", 2);
    const a = await some.backend.generateKeypair();
    expect(some.calls()).toBe(3);
    const b = await some.backend.generateKeypair();
    expect(await a.privateKey.dh(b.publicKey)).toEqual(await b.privateKey.dh(a.publicKey));
    const sealed = failing("generateKey", "OperationError", 1);
    await sealed.backend.generateSealedKeypair();

    const always = failing("generateKey", "OperationError", Infinity);
    await expect(always.backend.generateKeypair()).rejects.toThrow("injected");
    expect(always.calls()).toBe(X25519_GENERATE_ATTEMPTS);

    const unsupported = failing("generateKey", "NotSupportedError", Infinity);
    await expect(unsupported.backend.generateKeypair()).rejects.toThrow("injected");
    expect(unsupported.calls()).toBe(1);
  });

  test("import falls back to noble on DataError and still rejects bad encodings", async () => {
    const raw = globalThis.crypto.getRandomValues(new Uint8Array(32));
    const peer = await noble.generateKeypair();
    const { backend } = failing("importKey", "DataError", Infinity);
    const key = await backend.importPkcs8(encodePkcs8(raw));
    expect(await key.dh(peer.publicKey)).toEqual(
      await (await noble.importPkcs8(encodePkcs8(raw))).dh(peer.publicKey),
    );
    await expect(backend.importPkcs8(new Uint8Array(48))).rejects.toThrow("PKCS #8");
    const other = failing("importKey", "NotSupportedError", 1);
    await expect(other.backend.importPkcs8(encodePkcs8(raw))).rejects.toThrow("injected");
  });
});

test("selects pure JS when subtle is unavailable", () => {
  expect(selectBackend(undefined)).toBe(noble);
});

describe.each(backends)("%s", (_name, backend) => {
  useBackend(backend);

  test("generates keys that agree on a shared secret", async () => {
    const a = await generateKeypair();
    const b = await generateKeypair();
    expect(a.publicKey).toHaveLength(32);
    expect(b.publicKey).toHaveLength(32);
    expect(a.publicKey).not.toEqual(b.publicKey);
    expect(await dh(a.privateKey, b.publicKey)).toEqual(await dh(b.privateKey, a.publicKey));
  });

  test("imports a private key whose first byte is zero", async () => {
    const raw = globalThis.crypto.getRandomValues(new Uint8Array(32));
    raw[0] = 0;
    const peer = await noble.generateKeypair();
    const key = await backend.importPkcs8(encodePkcs8(raw));
    const expected = await (await noble.importPkcs8(encodePkcs8(raw))).dh(peer.publicKey);
    expect(await dh(key, peer.publicKey)).toEqual(expected);
  });

  test("rejects malformed and low-order public keys", async () => {
    const keypair = await generateKeypair();
    for (const publicKey of [new Uint8Array(31), new Uint8Array(33), new Uint8Array(32)]) {
      await expect(dh(keypair.privateKey, publicKey)).rejects.toThrow();
    }
    const one = new Uint8Array(32);
    one[0] = 1;
    await expect(dh(keypair.privateKey, one)).rejects.toThrow();
  });
});
