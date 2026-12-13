import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { expect, test } from "vitest";
import { generateKeypair } from "../../keywire/src/noise/crypto.ts";
import { dialRelay } from "../../keywire/src/relay.ts";
import { helloOf, world } from "../../keywire/src/relay-server/test-relay.ts";
import { circuit, register } from "../../keywire/src/relay-server/test-transit.ts";
import { TRANSIT, terminalPins } from "../../keywire/src/relay-server/transit-policy.ts";
import { WsPath } from "../../keywire/src/ws.ts";
import { startWorker } from "./start-worker.ts";

test("a spent ticket survives eviction while the registered target stays available", async () => {
  const w = await world();
  const { url, harness } = await startWorker({});
  const target = () =>
    dialRelay(url, { network: w.network, keypair: w.remote, credentials: w.nodeCredentials });
  try {
    const initial = await target();
    const key = initial.peer;
    initial.close();
    const first = await generateKeypair();
    const signer = generateKeyPairSync("ed25519");
    const u64 = (n: number) => {
      const b = Buffer.alloc(8);
      b.writeBigUInt64BE(BigInt(n));
      return b;
    };
    const binding = Buffer.concat([
      Buffer.from(`${TRANSIT}\0`),
      w.network,
      Buffer.from("wss://first.example/\0"),
      first.publicKey,
      Buffer.alloc(32, 5),
      u64(1),
      Buffer.from(`wss://${new URL(url).host}/\0`),
      key,
      signer.publicKey.export({ format: "der", type: "spki" }).subarray(-32),
      u64(2),
    ]);
    const body = Buffer.concat([
      createHash("sha256").update(binding).digest(),
      Buffer.from([2, 138]),
      u64(Math.floor(Date.now() / 1000) + 3600),
    ]);
    const manifest = Buffer.concat([body, sign(null, body, signer.privateKey)]);
    const pins = terminalPins(new Uint8Array(binding), new Uint8Array(manifest));
    const vars = {
      TRANSIT_BINDING: binding.toString("base64"),
      TRANSIT_MANIFEST: manifest.toString("base64"),
    };
    await harness.update((opts) => ({
      ...opts,
      workers: [{ configPath: "./wrangler.jsonc", vars }],
    }));
    const conn = await target();
    let opened = 0;
    await register(conn, pins.id, (s) => {
      opened++;
      void s.write(Uint8Array.of(1, 42, 43));
    });
    async function use(nonce: number, replay = false) {
      const ws = new WebSocket(url + pins.scope, TRANSIT);
      ws.binaryType = "arraybuffer";
      await new Promise((resolve, reject) => {
        ws.onopen = resolve;
        ws.onerror = reject;
      });
      const path = WsPath.accept(ws, 1 << 20);
      const { inner, close } = await circuit(
        { read: () => path.read(), send: async (b) => path.send(b), close: () => path.close() },
        pins,
        first,
        w.second,
        w.nodeId,
        nonce,
        helloOf(w.secondCredentials),
      );
      try {
        if (replay) {
          // A spent ticket is refused, and the caller reads that.
          expect(await inner.exact(1)).toEqual(Uint8Array.of(0));
          return;
        }
        const status = await inner.exact(1);
        expect(status).toEqual(Uint8Array.of(1));
        return await inner.exact(2);
      } finally {
        close();
      }
    }
    expect(await use(8)).toEqual(Uint8Array.of(42, 43));
    await conn.probe(2000);
    await harness
      .getWorker("keywire-relay")
      .evictDurableObject("RelayNetwork", { name: pins.scope, webSockets: "hibernate" });
    await use(8, true);
    expect(await use(9)).toEqual(Uint8Array.of(42, 43));
    expect(opened).toBe(2);
    conn.close();
  } finally {
    await harness.close();
  }
});
