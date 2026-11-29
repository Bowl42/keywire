import { describe, expect, test } from "vitest";
import { setBackendForTest } from "./backends.ts";
import type { Bytes } from "./crypto.ts";
import { Handshake, type Pattern } from "./handshake.ts";
import { backends } from "./testutil.ts";

const empty = new Uint8Array(0);

describe.each<Pattern>(["IK", "XX", "XXpsk3"])("%s across backends", (pattern) => {
  test.each(backends)("%s initiates", async (_name, initiatorBackend) => {
    const responderBackend = backends.find(([, backend]) => backend !== initiatorBackend)![1];
    const a = await initiatorBackend.generateKeypair();
    const b = await responderBackend.generateKeypair();
    const psk = pattern === "XXpsk3" ? { psk: new Uint8Array(32).fill(7) } : {};
    const restore = setBackendForTest(initiatorBackend);
    try {
      const init = await Handshake.create({
        pattern,
        initiator: true,
        static: a,
        ...(pattern === "IK" ? { remoteStatic: b.publicKey } : {}),
        ...psk,
      });
      setBackendForTest(responderBackend);
      const resp = await Handshake.create({ pattern, initiator: false, static: b, ...psk });
      let [w, r] = [init, resp];
      while (!init.done || !resp.done) {
        const payload: Bytes = new TextEncoder().encode("handshake payload");
        expect(await r.readMessage(await w.writeMessage(payload))).toEqual(payload);
        [w, r] = [r, w];
      }
      expect(init.hash).toEqual(resp.hash);
      expect(init.remoteStatic).toEqual(b.publicKey);
      expect(resp.remoteStatic).toEqual(a.publicKey);
      const i = init.ciphers();
      const s = resp.ciphers();
      for (const [send, recv] of [
        [i.send, s.recv],
        [s.send, i.recv],
      ] as const) {
        for (const payload of [empty, new TextEncoder().encode("transport payload")]) {
          expect(await recv.decryptWithAd(empty, await send.encryptWithAd(empty, payload))).toEqual(
            payload,
          );
        }
      }
    } finally {
      restore();
    }
  });
});
