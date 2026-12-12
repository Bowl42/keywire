import { bytesToHex } from "@noble/hashes/utils.js";
import { expect, test, vi } from "vitest";
import { TokenKind } from "../gen/keywire/v1/guest_pb.ts";
import { guestRelayHello } from "../guest/relay-hello.ts";
import { paths } from "../guest/test-path.ts";
import { guestHello } from "../guest.ts";
import { generateKeypair } from "../noise/crypto.ts";
import { TEST_APP } from "../test-app.ts";
import {
  bytes,
  type Cleanup,
  helloOf,
  nodeAt,
  now,
  session,
  testRelay,
  world,
} from "./test-relay.ts";
import { circuit, register } from "./test-transit.ts";

test("ordinary and transit sessions share admission and release capacity on close", async () => {
  const cleanup: Cleanup = [];
  vi.spyOn(Date, "now").mockReturnValue(now);
  try {
    const w = await world();
    const keypair = await generateKeypair();
    const first = await generateKeypair();
    const terminal = {
      scope: bytesToHex(w.network),
      network: w.network,
      id: bytes(3),
      host: "last.test",
      key: keypair.publicKey,
      first: first.publicKey,
      generation: 1n,
      binding: bytes(4),
      manifest: bytes(5),
      expires: now + 60000,
    };
    const { relay } = testRelay(cleanup, { keypair, terminal, sessions: 4, guestSessions: 3 });
    const { conn } = await nodeAt(relay, w.network, w.remote, w.nodeCredentials, cleanup);
    await register(conn, terminal.id, (s) => void s.write(Uint8Array.of(1)));
    function share(keypair: typeof w.second) {
      return guestRelayHello(
        guestHello({
          app: TEST_APP,
          network: w.network,
          remote: w.remote.publicKey,
          keypair,
          anonymous: true,
        }),
        w.token(TokenKind.SHARE, { anonymous: true, grantee: keypair.publicKey }),
        w.network,
        w.remote.publicKey,
        new Uint8Array(),
        undefined,
        keypair.publicKey,
      );
    }
    async function dial(nonce: number, guest = false) {
      const caller = guest ? await generateKeypair() : w.second;
      const { local, remote } = await paths(cleanup);
      const admission = relay.admit(`/${terminal.scope}`, undefined, true);
      if (!admission.ok) throw new Error("admission refused");
      const served = admission.serve(remote);
      const c = await circuit(
        { read: () => local.read(), send: async (b) => local.send(b), close: () => local.close() },
        terminal,
        first,
        caller,
        w.nodeId,
        nonce,
        guest ? share(caller) : helloOf(w.secondCredentials),
        guest,
      );
      cleanup.push(c);
      return { ...c, served };
    }
    const ordinary = async () =>
      (await session(relay, w.network, () => helloOf(w.memberCredentials), cleanup, w.client))
        .admitted;
    for (const nonce of [3, 4]) {
      const guest = await dial(nonce, true);
      expect(await guest.inner.exact(1)).toEqual(Uint8Array.of(1));
    }
    const excess = await dial(5, true);
    expect(await excess.inner.exact(1)).toEqual(Uint8Array.of(2));
    const guest = async () => {
      const key = await generateKeypair();
      return (await session(relay, w.network, () => share(key), cleanup, key)).admitted;
    };
    expect(await guest()).toBe(true);
    expect(await guest()).toBe(false);
    const active = await dial(1);
    expect(await active.inner.exact(1)).toEqual(Uint8Array.of(1));
    expect(await ordinary()).toBe(true);
    expect(await ordinary()).toBe(true);
    expect(await ordinary()).toBe(false);
    active.close();
    await active.served;
    expect(await ordinary()).toBe(true);
    const busy = await dial(2);
    expect(await busy.inner.exact(1)).toEqual(Uint8Array.of(2));
  } finally {
    for (const c of cleanup.reverse()) c.close();
    vi.restoreAllMocks();
  }
});
