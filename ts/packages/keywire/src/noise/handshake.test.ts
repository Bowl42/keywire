import { beforeEach, describe, expect, test } from "vitest";
import { MAX_MESSAGE } from "./cipher.ts";
import { type Bytes, generateKeypair, type Keypair } from "./crypto.ts";
import { Handshake, type HandshakeConfig } from "./handshake.ts";
import { backends, useBackend } from "./testutil.ts";

const enc = (s: string): Bytes => new TextEncoder().encode(s);
const empty = new Uint8Array(0);

async function run(init: Handshake, resp: Handshake): Promise<void> {
  let [w, r] = [init, resp];
  while (!init.done || !resp.done) {
    await r.readMessage(await w.writeMessage(empty));
    [w, r] = [r, w];
  }
}

async function pair(i: Omit<HandshakeConfig, "initiator">, r: Omit<HandshakeConfig, "initiator">) {
  return [
    await Handshake.create({ ...i, initiator: true }),
    await Handshake.create({ ...r, initiator: false }),
  ] as const;
}

describe.each(backends)("%s", (_name, backend) => {
  useBackend(backend);

  describe("IK", () => {
    let a: Keypair;
    let b: Keypair;
    beforeEach(async () => {
      a = await generateKeypair();
      b = await generateKeypair();
    });
    const prologue = enc("network-1");

    test("authenticates both sides", async () => {
      const [init, resp] = await pair(
        { pattern: "IK", prologue, static: a, remoteStatic: b.publicKey },
        { pattern: "IK", prologue, static: b },
      );
      await run(init, resp);
      expect(resp.remoteStatic).toEqual(a.publicKey);
      expect(init.remoteStatic).toEqual(b.publicKey);
    });

    test("rejects a responder that is not the expected key", async () => {
      const [init, resp] = await pair(
        { pattern: "IK", prologue, static: a, remoteStatic: b.publicKey },
        { pattern: "IK", prologue, static: await generateKeypair() },
      );
      await expect(run(init, resp)).rejects.toThrow();
    });

    test("rejects a different prologue", async () => {
      const [init, resp] = await pair(
        { pattern: "IK", prologue, static: a, remoteStatic: b.publicKey },
        { pattern: "IK", prologue: enc("network-2"), static: b },
      );
      await expect(run(init, resp)).rejects.toThrow();
    });

    test("rejects a tampered message", async () => {
      const [init, resp] = await pair(
        { pattern: "IK", prologue, static: a, remoteStatic: b.publicKey },
        { pattern: "IK", prologue, static: b },
      );
      const msg = await init.writeMessage(empty);
      msg[msg.length - 1]! ^= 1;
      await expect(resp.readMessage(msg)).rejects.toThrow();
    });

    test("requires the remote static key", async () => {
      await expect(
        Handshake.create({ pattern: "IK", initiator: true, static: a }),
      ).rejects.toThrow();
    });

    test("enforces turn order", async () => {
      const [init] = await pair(
        { pattern: "IK", prologue, static: a, remoteStatic: b.publicKey },
        { pattern: "IK", prologue, static: b },
      );
      await expect(init.readMessage(empty)).rejects.toThrow(/turn/);
    });
  });

  describe("XXpsk3", () => {
    let a: Keypair;
    let b: Keypair;
    beforeEach(async () => {
      a = await generateKeypair();
      b = await generateKeypair();
    });
    const psk = new Uint8Array(32).fill(7);

    test("pairs with the shared secret", async () => {
      const [init, resp] = await pair(
        { pattern: "XXpsk3", static: a, psk },
        { pattern: "XXpsk3", static: b, psk },
      );
      await run(init, resp);
      expect(init.hash).toEqual(resp.hash);
      expect(resp.remoteStatic).toEqual(a.publicKey);
    });

    test("rejects a wrong secret", async () => {
      const [init, resp] = await pair(
        { pattern: "XXpsk3", static: a, psk },
        { pattern: "XXpsk3", static: b, psk: new Uint8Array(32).fill(8) },
      );
      await expect(run(init, resp)).rejects.toThrow();
    });

    test("requires a 32-byte secret", async () => {
      await expect(
        Handshake.create({ pattern: "XXpsk3", initiator: false, static: a, psk: enc("short") }),
      ).rejects.toThrow();
    });
  });

  describe("transport", () => {
    let a: Keypair;
    let b: Keypair;
    beforeEach(async () => {
      a = await generateKeypair();
      b = await generateKeypair();
    });

    async function ciphers() {
      const [init, resp] = await pair(
        { pattern: "IK", static: a, remoteStatic: b.publicKey },
        { pattern: "IK", static: b },
      );
      await run(init, resp);
      return [init.ciphers(), resp.ciphers()] as const;
    }

    test("enforces the message limit", async () => {
      const [i] = await ciphers();
      await expect(
        i.send.encryptWithAd(empty, new Uint8Array(MAX_MESSAGE - 16 + 1)),
      ).rejects.toThrow(/limit/);
      await expect(
        i.send.encryptWithAd(empty, new Uint8Array(MAX_MESSAGE - 16)),
      ).resolves.toHaveLength(MAX_MESSAGE);
    });

    test("a failed decryption ends the cipher", async () => {
      const [i, r] = await ciphers();
      const good = await i.send.encryptWithAd(empty, enc("one"));
      const bad = good.slice();
      bad[0]! ^= 1;
      await expect(r.recv.decryptWithAd(empty, bad)).rejects.toThrow(/decryption/);
      await expect(r.recv.decryptWithAd(empty, good)).rejects.toThrow(/failed earlier/);
    });

    test("overlapping encryptions use distinct nonces", async () => {
      const [i, r] = await ciphers();
      const cts = await Promise.all(
        [enc("a"), enc("b"), enc("c")].map((m) => i.send.encryptWithAd(empty, m)),
      );
      for (const [n, ct] of cts.entries()) {
        expect(new TextDecoder().decode(await r.recv.decryptWithAd(empty, ct))).toBe("abc"[n]);
      }
    });
  });
});
