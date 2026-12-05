import * as legacy from "keywire-legacy";
import { dialRelay as legacyRelay, dialViaRelay as legacyVia } from "keywire-legacy/dial";
import { expect, inject, test } from "vitest";
import { dialViaRelay } from "./forward.ts";
import { importKeypair } from "./noise/import.ts";
import { fromHex } from "./noise/testutil.ts";
import { dialRelay } from "./relay.ts";
import { RelayHints } from "./relay-hints.ts";
import { Roster } from "./roster/state.ts";
import { syncRoster } from "./roster-sync/sync.ts";

const peer = inject("echo");
const network = fromHex(peer.network);
const remote = fromHex(peer.forwardKey);
const credentials = peer.clientCredentials.split(",").map(fromHex);

test("learns five owner relays through service 9, retaining signed bootstrap URLs", async () => {
  const keypair = await importKeypair(fromHex(peer.clientPkcs8), fromHex(peer.clientPublic));
  const opts = { app: "interop", network, keypair, remote, credentials };
  const relay = await dialRelay(peer.relayURL, { network, keypair, credentials });
  const conn = await dialViaRelay(relay, fromHex(peer.forwardNode), opts);
  try {
    const roster = Roster.open(network, credentials, Date.now());
    await syncRoster(conn, roster, () => {}).sync();
    const hints = new RelayHints(roster);
    hints.attach(conn, keypair.publicKey, remote);
    const owner = roster.owners().find((o) => o.noiseKey.every((v, i) => v === remote[i]))!;
    expect(owner.relays).toHaveLength(2);
    await expect.poll(() => hints.urls(remote, owner.relays)).toHaveLength(5);
    const learned = hints.urls(remote, owner.relays);
    expect(learned).toEqual(peer.forwardRelays.split(","));
    const extra = await dialRelay(learned[4]!, { network, keypair, credentials });
    try {
      const target = await dialViaRelay(extra, fromHex(peer.forwardNode), opts);
      const stream = target.openStream();
      await stream.write(Uint8Array.of(42));
      await stream.closeWrite();
      expect(await stream.read()).toEqual(Uint8Array.of(42));
      target.close();
    } finally {
      extra.close();
    }
  } finally {
    conn.close();
    relay.close();
  }
});

test("published 0.6.1 member and anonymous guest reach a five-relay Node", async () => {
  const keypair = await legacy.importKeypair(fromHex(peer.clientPkcs8), fromHex(peer.clientPublic));
  for (const url of peer.forwardRelays.split(",")) {
    const relay = await legacyRelay(url, { network, keypair, credentials });
    try {
      const conn = await legacyVia(relay, fromHex(peer.forwardNode), {
        app: "interop",
        network,
        keypair,
        remote,
        credentials,
      });
      const roster = legacy.Roster.open(network, credentials, Date.now());
      // The legacy Client's roster exchange must accept the new Node's records.
      const client = new legacy.Client({ app: "interop", network, keypair, roster, passive: true });
      try {
        await client.connect(peer.url, fromHex(peer.key));
        await client.syncRoster(fromHex(peer.key));
        expect(
          roster.owners().find((o) => o.noiseKey.every((v, i) => v === remote[i]))?.relays,
        ).toHaveLength(2);
        const stream = conn.openStream();
        await stream.write(Uint8Array.of(7));
        await stream.closeWrite();
        expect(await stream.read()).toEqual(Uint8Array.of(7));
      } finally {
        client.close();
        conn.close();
      }
    } finally {
      relay.close();
    }
    const guest = await legacy.dialGuestRelay(url, {
      app: "interop",
      network,
      remote,
      keypair: await legacy.importKeypair(fromHex(peer.guestPkcs8), fromHex(peer.guestPublic)),
      anonymous: true,
      token: fromHex(peer.guestShare),
    });
    try {
      const incoming = await guest.acceptExtensionStream();
      expect(incoming.service).toBe(17);
      const stream = guest.openExtensionStream(17);
      await stream.write(new TextEncoder().encode("hi"));
      await stream.closeWrite();
      let text = "";
      for (let bytes = await stream.read(); bytes; bytes = await stream.read())
        text += new TextDecoder().decode(bytes);
      expect(text).toBe("echo: hi");
    } finally {
      guest.close();
    }
  }
});
