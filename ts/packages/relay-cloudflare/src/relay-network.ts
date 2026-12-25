import { DurableObject } from "cloudflare:workers";
import { type Bytes, importKeypair, type Keypair } from "@openvandra/keywire";
import {
  CLOSE_INCOMPATIBLE,
  chooseSubprotocol,
  DISCOVERY_SERVICE,
  INCOMPATIBLE_REASON,
  Relay,
  type RelayPath,
  type RelayService,
  type SavedRelaySession,
  SUBPROTOCOL,
} from "@openvandra/keywire/relay-server";
import { DiscoveryService } from "@openvandra/keywire/relay-server/discovery";
import { settings } from "./config.ts";
import { DIRECTORY } from "./directory-object.ts";
import type { Env } from "./env.ts";
import { clientAddress, urlNetwork } from "./request.ts";
import { SocketPath } from "./socket-path.ts";

// SWEEP_MS is how often the Relay is swept while any socket is open.
const SWEEP_MS = 60_000;

// Attachment is what a socket keeps while the object is out of memory: its
// session, saved while idle; none while busy, when it cannot be restored.
interface Attachment {
  network: string;
  saved?: SavedRelaySession | undefined;
}

// RelayNetwork holds the relay sessions of one Network: the object is named
// by the Network's id, and its Relay serves no other. It accepts sockets
// for hibernation, so that while its sessions are idle it may leave memory
// and costs nothing; the sockets stay open, and the next event brings the
// Relay back with their sessions.
export class RelayNetwork extends DurableObject<Env> {
  readonly #paths = new Map<WebSocket, SocketPath>();
  #network = "";
  #relay: Promise<Relay> | undefined;
  // discovery serves the listings of this Network's Nodes, into the one
  // directory, for a relay serving discovery.
  #discovery: DiscoveryService | undefined;
  #sweeping = false;

  override async fetch(req: Request): Promise<Response> {
    const path = new URL(req.url).pathname;
    const network = urlNetwork(path);
    if (network === "") return new Response("no network\n", { status: 400 });
    const admission = (await this.#ready(network)).admit(path, {
      remoteAddress: clientAddress(req.headers),
      headers: req.headers,
    });
    if (!admission.ok) return new Response(admission.body, { status: admission.status });
    const offered = req.headers.get("Sec-WebSocket-Protocol")?.split(",") ?? [];
    const chosen = chooseSubprotocol(offered);
    if (chosen === undefined) {
      admission.cancel();
      return new Response("unsupported subprotocol\n", { status: 400 });
    }
    const [client, server] = Object.values(new WebSocketPair()) as [WebSocket, WebSocket];
    if (chosen !== SUBPROTOCOL) {
      // A client of another keywire version, closed at once.
      admission.cancel();
      server.accept();
      server.close(CLOSE_INCOMPATIBLE, INCOMPATIBLE_REASON);
      return new Response(null, {
        status: 101,
        webSocket: client,
        headers: { "Sec-WebSocket-Protocol": chosen },
      });
    }
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment({ network } satisfies Attachment);
    void admission.serve(this.#socket(server));
    await this.#sweep();
    return new Response(null, {
      status: 101,
      webSocket: client,
      headers: { "Sec-WebSocket-Protocol": SUBPROTOCOL },
    });
  }

  override async webSocketMessage(ws: WebSocket, message: ArrayBuffer | string): Promise<void> {
    (await this.#path(ws))?.message(message);
  }

  override async webSocketClose(ws: WebSocket): Promise<void> {
    (await this.#path(ws))?.ended("closed");
  }

  override async webSocketError(ws: WebSocket): Promise<void> {
    (await this.#path(ws))?.ended("error");
  }

  override async alarm(): Promise<void> {
    this.#sweeping = false;
    const ws = this.ctx.getWebSockets()[0];
    if (!ws) return;
    const network = this.#network || attachment(ws)?.network;
    if (!network) return;
    (await this.#ready(network)).sweep();
    // The directory keeps the listings of the sessions still here.
    await this.#directory()
      ?.renew(this.#discovery?.sessions() ?? [])
      .catch(() => {});
    await this.#sweep();
  }

  // path is ws's, once the Relay is back in memory; none for a socket
  // whose session could not be restored, which is closed.
  async #path(ws: WebSocket): Promise<SocketPath | undefined> {
    if (!this.#relay) {
      const network = attachment(ws)?.network;
      if (!network) {
        ws.close(1011, "");
        return undefined;
      }
      await this.#ready(network);
    } else await this.#relay;
    return this.#paths.get(ws);
  }

  // sweep makes sure the next sweep is due while any socket is open.
  async #sweep(): Promise<void> {
    if (this.#sweeping || this.ctx.getWebSockets().length === 0) return;
    this.#sweeping = true;
    if ((await this.ctx.storage.getAlarm()) === null)
      await this.ctx.storage.setAlarm(Date.now() + SWEEP_MS);
  }

  #ready(network: string): Promise<Relay> {
    this.#relay ??= this.#start(network);
    return this.#relay;
  }

  #socket(ws: WebSocket): SocketPath {
    const path = new SocketPath(ws, () => this.#paths.delete(ws));
    this.#paths.set(ws, path);
    return path;
  }

  // start makes the Relay and restores the sessions of the sockets kept
  // while the object was out of memory.
  async #start(network: string): Promise<Relay> {
    this.#network = network;
    const id = Uint8Array.from(network.match(/../g)!, (b) => parseInt(b, 16));
    const s = settings(this.env);
    const directory = this.#directory();
    if (directory)
      this.#discovery = new DiscoveryService({ ...s.discovery, domain: s.domain, directory });
    const discovery = this.#discovery;
    const relay = new Relay({
      domain: s.domain,
      keypair: await this.#keypair(),
      networks: [id],
      log: (event, prefix) => console.log(`${event} network=${prefix}`),
      hibernation: { save: (path, saved) => this.#save(path, saved) },
      ...(discovery
        ? {
            services: new Map<number, RelayService>([[DISCOVERY_SERVICE, discovery]]),
            clientAddr: (req) => discovery.clientAddr(req),
          }
        : {}),
    });
    const kept = this.ctx.getWebSockets().filter((ws) => !this.#paths.has(ws));
    await Promise.all(
      kept.map(async (ws) => {
        const saved = attachment(ws)?.saved;
        const path = this.#socket(ws);
        if (!saved || !(await relay.restore(path, saved))) path.close();
      }),
    );
    return relay;
  }

  // directory is the one directory, for a relay serving discovery.
  #directory() {
    return settings(this.env).discovery
      ? this.env.DISCOVERY_DIRECTORY.getByName(DIRECTORY)
      : undefined;
  }

  #save(path: RelayPath, saved: SavedRelaySession | undefined): void {
    try {
      (path as SocketPath).ws.serializeAttachment({
        network: this.#network,
        saved,
      } satisfies Attachment);
    } catch {
      // The socket closed meanwhile.
    }
  }

  // keypair is this object's Noise key, made once and kept in its storage.
  async #keypair(): Promise<Keypair> {
    const storage = this.ctx.storage;
    let stored = await storage.get<{ pkcs8: Bytes; publicKey: Bytes }>("keypair");
    if (!stored) {
      const k = (await crypto.subtle.generateKey({ name: "X25519" }, true, [
        "deriveBits",
      ])) as CryptoKeyPair;
      stored = {
        pkcs8: new Uint8Array(
          (await crypto.subtle.exportKey("pkcs8", k.privateKey)) as ArrayBuffer,
        ),
        publicKey: new Uint8Array(
          (await crypto.subtle.exportKey("raw", k.publicKey)) as ArrayBuffer,
        ),
      };
      await storage.put("keypair", stored);
    }
    return importKeypair(stored.pkcs8, stored.publicKey);
  }
}

function attachment(ws: WebSocket): Attachment | undefined {
  return (ws.deserializeAttachment() as Attachment | null) ?? undefined;
}
