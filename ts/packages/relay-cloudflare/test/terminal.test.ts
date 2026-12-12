import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { importKeypair } from "@bowl42/keywire";
import { dialRelay } from "@bowl42/keywire/dial";
import { expect, inject, test } from "vitest";
import { concat, generateKeypair } from "../../keywire/src/noise/crypto.ts";
import { Handshake } from "../../keywire/src/noise/handshake.ts";
import { startWorker } from "./start-worker.ts";

const hex = (s: string) => new Uint8Array(Buffer.from(s, "hex"));
function u64(n: number) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n));
  return b;
}

test("a terminal advertises only after the object verifies its key and generation", async () => {
  const world = inject("worker");
  const home = world.peers[0]!;
  const network = hex(home.network);
  const keypair = await importKeypair(hex(world.clientPkcs8), hex(world.clientPublic));
  const credentials = home.clientCredentials.split(",").map(hex);
  const { url, harness } = await startWorker({});
  try {
    const relay = await dialRelay(url, { network, keypair, credentials });
    const key = relay.peer;
    relay.close();
    const first = await generateKeypair();
    let bound = new Uint8Array();
    const signer = generateKeyPairSync("ed25519");
    const pk = signer.publicKey.export({ format: "der", type: "spki" }).subarray(-32);
    const path = "https://b.example/.well-known/keywire-transit";
    async function update(
      generation: number,
      noise: Uint8Array,
      lifetime = 3600,
      firstGeneration = 1,
      suffix = "",
    ) {
      const binding = Buffer.concat([
        Buffer.from("keywire.transit.v1\0"),
        network,
        Buffer.from("wss://a.example/\0"),
        first.publicKey,
        Buffer.alloc(32, 3),
        u64(firstGeneration),
        Buffer.from("wss://b.example/\0"),
        noise,
        pk,
        u64(generation),
      ]);
      bound = new Uint8Array(binding);
      const body = Buffer.concat([
        createHash("sha256").update(binding).digest(),
        Buffer.from([2, 138]),
        u64(Math.floor(Date.now() / 1000) + lifetime),
      ]);
      const manifest = Buffer.concat([body, sign(null, body, signer.privateKey)]);
      const vars = {
        TRANSIT_BINDING: binding.toString("base64"),
        TRANSIT_MANIFEST: manifest.toString("base64") + suffix,
      };
      await harness.update((options) => ({
        ...options,
        workers: [{ configPath: "./wrangler.jsonc", vars }],
      }));
      return (await harness.fetch(path)).status;
    }
    expect(await update(3, key)).toBe(200);
    expect(await update(2, key)).toBe(404);
    expect(await update(3, key, 3600, 2)).toBe(404);
    expect(await update(3, key, 3600, 1, "\n")).toBe(404);
    expect(await update(4, Buffer.alloc(32, 1))).toBe(404);
    expect(await update(4, key)).toBe(200);
    expect(await update(4, key, 86400 + 60)).toBe(404);
    expect(await update(4, key, -60)).toBe(404);
    // Wake the object via ordinary traffic while its manifest is expired.
    const ordinary = await dialRelay(url, { network, keypair, credentials });
    ordinary.close();
    expect(await update(4, key)).toBe(200);
    const mixed = await harness.fetch(`https://b.example/relay/${home.network}`, {
      headers: { Upgrade: "websocket", "Sec-WebSocket-Protocol": "keywire.v1, keywire.transit.v1" },
    });
    expect(mixed.status).toBe(403);
    const response = await harness.fetch(`https://b.example/${home.network}`, {
      headers: { Upgrade: "websocket", "Sec-WebSocket-Protocol": "keywire.transit.v1" },
    });
    expect(response.status).toBe(101);
    const ws = response.webSocket!;
    ws.accept();
    const ticket = concat(
      hex(home.forwardNode),
      new Uint8Array(16).fill(8),
      new Uint8Array(u64(Date.now() + 9000)),
      keypair.publicKey,
      Uint8Array.of(0),
    );
    const hs = await Handshake.create({
      pattern: "IK",
      initiator: true,
      static: first,
      remoteStatic: key,
      prologue: concat(bound, Uint8Array.of(2), ticket),
    });
    const answer = new Promise<Uint8Array<ArrayBuffer>>((resolve, reject) => {
      ws.addEventListener("message", (e) => resolve(new Uint8Array(e.data as ArrayBuffer)));
      ws.addEventListener("close", () => reject(new Error("binary handshake refused")));
    });
    ws.send(concat(ticket, await hs.writeMessage(new Uint8Array())));
    expect((await hs.readMessage(await answer)).length).toBe(0);
    ws.close(1000, "");
    await harness.update((opts) => ({
      ...opts,
      workers: [{ configPath: "./wrangler.jsonc", vars: { TRANSIT_WITHDRAW: home.network } }],
    }));
    expect((await harness.fetch(path)).status).toBe(204);
    expect(await update(4, key)).toBe(404);
    expect(await update(5, key)).toBe(200);
  } finally {
    await harness.close();
  }
});
