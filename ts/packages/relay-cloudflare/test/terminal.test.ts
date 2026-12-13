import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline";
import { importKeypair, type Stream } from "@bowl42/keywire";
import { dialRelay, dialViaRelay } from "@bowl42/keywire/dial";
import { expect, inject, test } from "vitest";
import { concat, generateKeypair } from "../../keywire/src/noise/crypto.ts";
import { Handshake } from "../../keywire/src/noise/handshake.ts";
import { peerBinary, removePeerBinary } from "../../keywire/test/peer-binary.ts";
import type { Peer, WorkerWorld } from "./setup.ts";
import { startWorker } from "./start-worker.ts";

const hex = (s: string) => new Uint8Array(Buffer.from(s, "hex"));
function u64(n: number) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n));
  return b;
}

async function echo(st: Pick<Stream, "read" | "write" | "closeWrite">, size: number) {
  const payload = new Uint8Array(size).map((_, i) => i * 7);
  const sent = st.write(payload).then(() => st.closeWrite());
  const got: number[] = [];
  for (let c = await st.read(); c; c = await st.read()) got.push(...c);
  expect(new Uint8Array(got)).toEqual(payload);
  await sent;
}

// A Go Node of a Network of its own, registered at the Worker under test: the
// peers of the shared Worker are registered at that one, and forwarding needs
// a target on the Worker whose withdrawal is being tried.
async function startPeer(world: WorkerWorld, url: string) {
  const bin = peerBinary();
  const args = ["-allow", world.clientPublic, "-invite", randomBytes(32).toString("hex")];
  args.push("-relay", url, "-guest", world.guestPublic);
  args.push("-loopback-secret", join(dirname(bin), "loopback-secret"));
  const child = spawn(bin, args, { stdio: ["ignore", "pipe", "inherit"] });
  const stop = () => {
    child.kill();
    removePeerBinary();
  };
  try {
    const line = await new Promise<string>((resolve, reject) => {
      child.once("exit", (code) => reject(new Error(`keywire-peer exited with ${code}`)));
      createInterface({ input: child.stdout! }).once("line", resolve);
    });
    return { peer: JSON.parse(line) as Peer, stop };
  } catch (error) {
    stop();
    throw error;
  }
}

test("a terminal advertises only after the object verifies its key and generation", {
  timeout: 120_000,
}, async () => {
  const world = inject("worker");
  const keypair = await importKeypair(hex(world.clientPkcs8), hex(world.clientPublic));
  const { url, harness } = await startWorker({});
  let stop = () => {};
  try {
    const started = await startPeer(world, url);
    stop = started.stop;
    const home = started.peer;
    const network = hex(home.network);
    const credentials = home.clientCredentials.split(",").map(hex);
    // An ordinary connection to the Node forwards, which the Node's own
    // registration may need a moment for, and again after a restart of the
    // Worker has the Node register anew.
    async function forwards() {
      const deadline = Date.now() + 40_000;
      for (;;) {
        const ordinary = await dialRelay(url, { network, keypair, credentials });
        try {
          const conn = await dialViaRelay(ordinary, hex(home.forwardNode), {
            app: "interop",
            network,
            keypair,
            remote: hex(home.forwardKey),
            credentials,
          });
          await echo(conn.openStream(), 4096);
          conn.close();
          return;
        } catch (error) {
          if ((error as { code?: string }).code !== "unreachable" || Date.now() > deadline)
            throw error;
        } finally {
          ordinary.close();
        }
        await new Promise((resolve) => setTimeout(resolve, 500));
      }
    }
    const relay = await dialRelay(url, { network, keypair, credentials });
    const key = relay.peer;
    relay.close();
    await forwards();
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
    // Withdrawing the terminal role leaves ordinary relaying of the same
    // Network alone.
    await forwards();
    expect(await update(4, key)).toBe(404);
    expect(await update(5, key)).toBe(200);
  } finally {
    stop();
    await harness.close();
  }
});
