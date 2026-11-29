import { describe, expect, test } from "vitest";
import { Handshake, type Pattern } from "./handshake.ts";
import {
  backends,
  fromHex as h,
  toHex as hex,
  keypairFromPrivate,
  useBackend,
} from "./testutil.ts";

interface Vector {
  protocol_name: string;
  init_prologue: string;
  init_psks?: string[];
  init_static: string;
  init_ephemeral: string;
  init_remote_static?: string;
  resp_prologue: string;
  resp_psks?: string[];
  resp_static: string;
  resp_ephemeral: string;
  handshake_hash: string;
  messages: { payload: string; ciphertext: string }[];
}

const patterns: Record<string, Pattern> = {
  Noise_IK_25519_AESGCM_SHA256: "IK",
  Noise_XX_25519_AESGCM_SHA256: "XX",
  Noise_XXpsk3_25519_AESGCM_SHA256: "XXpsk3",
};

import cacophony from "../../../../../testdata/vectors/noise/cacophony.json";

// Public-domain cacophony XX vector, from the same source as the shared vectors.
import xx from "./xx-vector.json";

const vectors: Vector[] = [...cacophony.vectors, xx];

const opt = <T>(v: T | undefined) => (v === undefined ? {} : v);

describe.each(backends)("%s", (_name, backend) => {
  useBackend(backend);

  describe("cacophony vectors", () => {
    test("cover every pattern", () => {
      expect(vectors.map((v) => patterns[v.protocol_name]).sort()).toEqual(["IK", "XX", "XXpsk3"]);
    });

    for (const v of vectors) {
      test(v.protocol_name, async () => {
        const pattern = patterns[v.protocol_name]!;
        const init = await Handshake.create({
          pattern,
          initiator: true,
          prologue: h(v.init_prologue),
          static: await keypairFromPrivate(h(v.init_static)),
          ephemeral: await keypairFromPrivate(h(v.init_ephemeral)),
          ...opt(v.init_remote_static && { remoteStatic: h(v.init_remote_static) }),
          ...opt(v.init_psks && { psk: h(v.init_psks[0]!) }),
        });
        const resp = await Handshake.create({
          pattern,
          initiator: false,
          prologue: h(v.resp_prologue),
          static: await keypairFromPrivate(h(v.resp_static)),
          ephemeral: await keypairFromPrivate(h(v.resp_ephemeral)),
          ...opt(v.resp_psks && { psk: h(v.resp_psks[0]!) }),
        });

        let i = 0;
        for (; !init.done; i++) {
          const [w, r] = i % 2 === 0 ? [init, resp] : [resp, init];
          const m = v.messages[i]!;
          const ct = await w.writeMessage(h(m.payload));
          expect(hex(ct), `message ${i}`).toBe(m.ciphertext);
          expect(hex(await r.readMessage(ct))).toBe(m.payload);
        }
        expect(resp.done).toBe(true);
        expect(hex(init.hash)).toBe(v.handshake_hash);
        expect(hex(resp.hash)).toBe(v.handshake_hash);

        const a = init.ciphers();
        const b = resp.ciphers();
        for (; i < v.messages.length; i++) {
          const [enc, dec] = i % 2 === 0 ? [a.send, b.recv] : [b.send, a.recv];
          const m = v.messages[i]!;
          const ct = await enc.encryptWithAd(new Uint8Array(0), h(m.payload));
          expect(hex(ct), `transport message ${i}`).toBe(m.ciphertext);
          expect(hex(await dec.decryptWithAd(new Uint8Array(0), ct))).toBe(m.payload);
        }
      });
    }
  });
});
