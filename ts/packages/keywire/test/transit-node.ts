// Loopback transport for the Go interop test. Pin verification on public
// WSS endpoints is exercised separately from these synthetic WS sockets.
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { createInterface } from "node:readline";
import { WebSocketServer } from "ws";
import { generateKeypair } from "../dist/index.js";
import { Relay, TRANSIT } from "../dist/relay-server/index.js";
import { WsPath } from "../dist/ws.js";

const keypair = await generateKeypair();
let manifest: Buffer;
const server = createServer((_, res) => res.end(manifest));
await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
const url = `ws://127.0.0.1:${(server.address() as AddressInfo).port}/`;
const input = createInterface({ input: process.stdin });
console.log(url, Buffer.from(keypair.publicKey).toString("hex"));
for await (const line of input) {
  const config = JSON.parse(line);
  const bytes = (s: string) => new Uint8Array(Buffer.from(s, "base64"));
  manifest = Buffer.from(config.manifest, "base64");
  const network = bytes(config.network);
  const relay = new Relay({
    keypair,
    networks: [network],
    ...(config.forwardsPerNode ? { forwardsPerNode: config.forwardsPerNode } : {}),
    terminal: {
      binding: bytes(config.binding),
      manifest: new Uint8Array(manifest),
      id: new Uint8Array(manifest.subarray(0, 32)),
      scope: Buffer.from(network).toString("hex"),
      network,
      first: bytes(config.first),
      key: keypair.publicKey,
      expires: Date.now() + 60000,
      host: new URL(url).host,
      generation: 2n,
    },
  });
  const wss = new WebSocketServer({ noServer: true });
  server.on("upgrade", (req, socket, head) => {
    const admission = relay.admit(
      req.url!,
      undefined,
      req.headers["sec-websocket-protocol"] === TRANSIT,
    );
    if (!admission.ok) {
      socket.destroy();
      return;
    }
    socket.once("close", admission.cancel);
    wss.handleUpgrade(req, socket, head, (ws) => {
      ws.binaryType = "arraybuffer";
      void admission.serve(WsPath.accept(ws as unknown as WebSocket, 1 << 20));
    });
  });
  console.log("ready");
}
server.close();
