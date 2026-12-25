// Prints the throughput of one stream relayed through local workerd to a Go
// Node; run with `pnpm perf`.
import { type Bytes, importKeypair } from "@openvandra/keywire";
import { dialRelay, dialViaRelay } from "@openvandra/keywire/dial";
import { expect, inject, test } from "vitest";

// INTEROP_APP is the application keywire-peer runs as.
const INTEROP_APP = "interop";

const world = inject("worker");
const fromHex = (s: string): Bytes => Uint8Array.from(s.match(/../g) ?? [], (b) => parseInt(b, 16));

test("relayed throughput", { timeout: 120_000 }, async () => {
  const peer = world.peers[0]!;
  const network = fromHex(peer.network);
  const keypair = await importKeypair(fromHex(world.clientPkcs8), fromHex(world.clientPublic));
  const credentials = peer.clientCredentials.split(",").map(fromHex);
  const relay = await dialRelay(world.url, { network, keypair, credentials });
  const conn = await dialViaRelay(relay, fromHex(peer.forwardNode), {
    app: INTEROP_APP,
    network,
    keypair,
    remote: fromHex(peer.forwardKey),
    credentials,
  });
  const st = conn.openStream();
  const total = 64 << 20;
  const chunk = new Uint8Array(256 << 10);
  const start = performance.now();
  const writer = (async () => {
    for (let n = 0; n < total; n += chunk.length) await st.write(chunk);
    await st.closeWrite();
  })();
  let got = 0;
  for (let c = await st.read(); c; c = await st.read()) got += c.length;
  await writer;
  const seconds = (performance.now() - start) / 1000;
  conn.close();
  relay.close();
  expect(got).toBe(total);
  // The echo carries every byte through the relay both ways.
  console.log(`relayed echo: ${((2 * total) / 2 ** 20 / seconds).toFixed(1)} MiB/s`);
});
