import { expect, test } from "vitest";
import { selectBackend, setBackendForTest } from "./backends.ts";
import { Handshake } from "./handshake.ts";
import { importKeypair } from "./import.ts";
import { noble } from "./noble.ts";
import { encodePkcs8 } from "./pkcs8.ts";
import { openKeypair } from "./sealed.ts";
import { webcrypto } from "./webcrypto.ts";

function withoutX25519(errorName = "NotSupportedError"): SubtleCrypto {
  return new Proxy(crypto.subtle, {
    get(target, property) {
      const method = Reflect.get(target, property);
      if (typeof method !== "function") return method;
      return (...args: unknown[]) => {
        if (
          args.some(
            (arg) =>
              arg === "X25519" ||
              (typeof arg === "object" && arg !== null && "name" in arg && arg.name === "X25519"),
          )
        ) {
          return Promise.reject(new DOMException("The operation is not supported.", errorName));
        }
        return Reflect.apply(method, target, args);
      };
    },
  });
}

test("unsupported X25519 imports an identity and completes a handshake with a native peer", async () => {
  const fallback = selectBackend(withoutX25519());
  const native = webcrypto(crypto.subtle);
  const { sealed: raw } = await noble.generateSealedKeypair();
  const restore = setBackendForTest(fallback);
  try {
    const identity = await importKeypair(encodePkcs8(raw.privateKey), raw.publicKey);
    const peer = await native.generateKeypair();
    const init = await Handshake.create({ pattern: "XX", initiator: true, static: identity });
    setBackendForTest(native);
    const resp = await Handshake.create({ pattern: "XX", initiator: false, static: peer });
    const payload = new TextEncoder().encode("fallback handshake");
    await resp.readMessage(await init.writeMessage(payload));
    await init.readMessage(await resp.writeMessage(payload));
    await resp.readMessage(await init.writeMessage(payload));
    expect(init.hash).toEqual(resp.hash);
    expect(resp.remoteStatic).toEqual(identity.publicKey);
    const ciphertext = await init.ciphers().send.encryptWithAd(new Uint8Array(), payload);
    expect(await resp.ciphers().recv.decryptWithAd(new Uint8Array(), ciphertext)).toEqual(payload);
  } finally {
    restore();
  }
});

test("wrapped identities remain readable across X25519 capability changes", async () => {
  const fallback = selectBackend(withoutX25519());
  const native = webcrypto(crypto.subtle);
  const peer = await native.generateKeypair();
  for (const writer of [native, fallback]) {
    const { sealed, keypair } = await writer.generateSealedKeypair();
    expect(sealed.kind).toBe("wrapped-v1");
    if (sealed.kind !== "wrapped-v1") throw new Error("expected wrapped record");
    expect(sealed.key.extractable).toBe(false);
    for (const reader of [fallback, native, webcrypto(withoutX25519("DataError"))]) {
      const restore = setBackendForTest(reader);
      try {
        const reopened = await openKeypair(structuredClone(sealed));
        expect(await reopened.privateKey.dh(peer.publicKey)).toEqual(
          await peer.privateKey.dh(keypair.publicKey),
        );
        const corrupt = structuredClone(sealed);
        corrupt.privateKey[0]! ^= 1;
        await expect(openKeypair(corrupt)).rejects.toThrow();
      } finally {
        restore();
      }
    }
  }
});
