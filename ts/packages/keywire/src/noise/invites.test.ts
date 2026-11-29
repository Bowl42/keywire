import { describe, expect, test } from "vitest";
import invites from "../../../../../testdata/vectors/pairing/invites.json";
import { Handshake } from "./handshake.ts";
import {
  backends,
  fromHex as h,
  toHex as hex,
  keypairFromPrivate,
  useBackend,
} from "./testutil.ts";

// A Go responder holding 8 open invites replays each candidate from
// message 1 with one ephemeral key; for every slot, the TypeScript dialer
// holding that slot's secret produces the same messages, hash and
// transport keys, which are those of a one-secret handshake.
describe.each(backends)("%s", (_name, backend) => {
  useBackend(backend);

  const empty = new Uint8Array(0);
  test("covers every slot of 8 open invites", () => {
    expect(invites.cases.map((c) => c.position)).toEqual([0, 1, 2, 3, 4, 5, 6, 7]);
    expect(new Set(invites.invite_secrets).size).toBe(8);
  });

  for (const c of invites.cases) {
    test(`slot ${c.position}`, async () => {
      const secret = h(invites.invite_secrets[c.position]!);
      const init = await Handshake.create({
        pattern: "XXpsk3",
        initiator: true,
        prologue: h(invites.prologue),
        static: await keypairFromPrivate(h(invites.initiator_static_private)),
        ephemeral: await keypairFromPrivate(h(invites.initiator_ephemeral_private)),
        psk: secret,
      });
      const responder = async (psk: ReturnType<typeof h>) =>
        Handshake.create({
          pattern: "XXpsk3",
          initiator: false,
          prologue: h(invites.prologue),
          static: await keypairFromPrivate(h(invites.responder_static_private)),
          ephemeral: await keypairFromPrivate(h(invites.responder_ephemeral_private)),
          psk,
        });
      const resp = await responder(secret);

      const m1 = await init.writeMessage(empty);
      expect(hex(m1)).toBe(c.message_1);
      await resp.readMessage(m1);
      expect(hex(await resp.writeMessage(empty))).toBe(c.message_2);
      await init.readMessage(h(c.message_2));
      const m3 = await init.writeMessage(h(invites.payload));
      expect(hex(m3)).toBe(c.message_3);
      expect(hex(await resp.readMessage(m3))).toBe(invites.payload);
      expect(hex(init.hash)).toBe(c.handshake_hash);
      expect(hex(resp.hash)).toBe(c.handshake_hash);

      const ping = h(invites.ping);
      expect(hex(await resp.ciphers().send.encryptWithAd(empty, ping))).toBe(c.responder_ping);
      expect(hex(await init.ciphers().send.encryptWithAd(empty, ping))).toBe(c.initiator_ping);

      // Another slot's secret writes the same message 2 but fails message 3.
      const other = await responder(h(invites.invite_secrets[(c.position + 1) % 8]!));
      await other.readMessage(m1);
      expect(hex(await other.writeMessage(empty))).toBe(c.message_2);
      await expect(other.readMessage(m3)).rejects.toThrow();
    });
  }
});
