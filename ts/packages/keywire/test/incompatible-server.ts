// Serves WebSockets as a server of another keywire version answers a client
// of this one: it takes keywire's subprotocol and closes at once with
// CLOSE_INCOMPATIBLE.
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { WebSocketServer } from "ws";
import { CLOSE_INCOMPATIBLE, INCOMPATIBLE_REASON, SUBPROTOCOL } from "../src/ws.ts";

declare module "vitest" {
  export interface ProvidedContext {
    incompatibleURL: string;
  }
}

export async function startIncompatible(): Promise<{ url: string; close(): void }> {
  const wss = new WebSocketServer({
    noServer: true,
    handleProtocols: (offered) => (offered.has(SUBPROTOCOL) ? SUBPROTOCOL : false),
  });
  const server = createServer((_, res) => res.writeHead(404).end());
  server.on("upgrade", (req, socket, head) =>
    wss.handleUpgrade(req, socket, head, (ws) => ws.close(CLOSE_INCOMPATIBLE, INCOMPATIBLE_REASON)),
  );
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `ws://127.0.0.1:${port}`,
    close: () => {
      for (const ws of wss.clients) ws.terminate();
      wss.close();
      server.close();
    },
  };
}
