// Serves the TypeScript Relay over WebSocket on loopback, as a host would,
// for interop tests: Go Nodes register at it and clients dial through it.
// It serves discovery too, its lookups beside it, as a Go relay with
// -discovery does.
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { Readable } from "node:stream";
import { WebSocketServer } from "ws";
import { MAX_BUFFERED } from "../src/conn.ts";
import { generateKeypair } from "../src/index.ts";
import { DiscoveryService } from "../src/relay-server/discovery/index.ts";
import { DISCOVERY_SERVICE, Relay, type RelayRequest } from "../src/relay-server/index.ts";
import { SUBPROTOCOL, WsPath } from "../src/ws.ts";

export async function startRelay(): Promise<{ url: string; close(): void }> {
  const discovery = new DiscoveryService();
  // Every test environment pairs through this Relay at once.
  const relay = new Relay({
    keypair: await generateKeypair(),
    pairSessionsPerNode: 64,
    pairsPerNodeMinute: 64,
    services: new Map([[DISCOVERY_SERVICE, discovery]]),
    clientAddr: (req) => discovery.clientAddr(req),
  });
  const wss = new WebSocketServer({
    noServer: true,
    handleProtocols: (offered) => (offered.has(SUBPROTOCOL) ? SUBPROTOCOL : false),
  });
  const server = createServer((req, res) => {
    const path = new URL(req.url ?? "/", "http://relay").pathname;
    if (path !== "/nearby" && path !== "/reach") {
      res.writeHead(404).end();
      return;
    }
    lookup(discovery, req, res).catch(() => res.destroy());
  });
  server.on("upgrade", (req, socket, head) => {
    const admission = relay.admit(new URL(req.url ?? "/", "http://relay").pathname, request(req));
    if (!admission.ok) {
      socket.end(`HTTP/1.1 ${admission.status} Refused\r\nConnection: close\r\n\r\n`);
      return;
    }
    socket.once("close", admission.cancel);
    wss.handleUpgrade(req, socket, head, (ws) => {
      if (ws.protocol !== SUBPROTOCOL) {
        ws.close(1002, "unsupported subprotocol");
        return;
      }
      ws.binaryType = "arraybuffer";
      const path = WsPath.accept(ws as unknown as WebSocket, MAX_BUFFERED);
      void admission.serve(path);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `ws://127.0.0.1:${port}`,
    close: () => {
      relay.close();
      wss.close();
      server.close();
    },
  };
}

// request is req as the Relay and discovery read it: its peer's address
// and its headers, a repeated one's values joined.
function request(req: IncomingMessage): RelayRequest & { headers: Headers } {
  const headers = new Headers();
  for (let i = 0; i + 1 < req.rawHeaders.length; i += 2)
    headers.append(req.rawHeaders[i]!, req.rawHeaders[i + 1]!);
  return { remoteAddress: req.socket.remoteAddress ?? "", headers };
}

// lookup hands req to discovery and writes its answer.
async function lookup(d: DiscoveryService, req: IncomingMessage, res: ServerResponse) {
  const { remoteAddress, headers } = request(req);
  const answer = await d.fetch(
    {
      url: `http://relay${req.url ?? "/"}`,
      method: req.method ?? "GET",
      headers,
      body:
        req.method === "POST"
          ? (Readable.toWeb(req) as ReadableStream<Uint8Array<ArrayBuffer>>)
          : null,
    },
    remoteAddress,
  );
  res.writeHead(answer.status, Object.fromEntries(answer.headers));
  if (answer.body) for await (const chunk of answer.body) res.write(chunk);
  res.end();
}
