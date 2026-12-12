import { DurableObject } from "cloudflare:workers";
import { type Bytes, importKeypair, type Keypair } from "@bowl42/keywire";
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
  TRANSIT,
} from "@bowl42/keywire/relay-server";
import { DiscoveryService } from "@bowl42/keywire/relay-server/discovery";
import { settings } from "./config.ts";
import { DIRECTORY } from "./directory-object.ts";
import type { Env } from "./env.ts";
import { clientAddress, urlNetwork } from "./request.ts";
import { SocketPath } from "./socket-path.ts";
import { terminal } from "./terminal.ts";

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
  #terminal = false;
  #withdrawn = false;
  protected allowsTransit(): boolean {
    return true;
  }

  override async fetch(req: Request): Promise<Response> {
    const path = new URL(req.url).pathname;
    if (path === "/.well-known/keywire-transit" && req.method === "GET") {
      const withdrawal = this.env.TRANSIT_WITHDRAW;
      if (withdrawal && /^[0-9a-f]{64}$/.test(withdrawal)) {
        await this.#ready(withdrawal);
        return new Response(null, {
          headers: { "Cache-Control": "no-store" },
          status: this.#withdrawn && this.#network === withdrawal ? 204 : 503,
        });
      }
      const pins = terminal(this.env);
      if (!pins || pins.host !== new URL(req.url).host) return new Response(null, { status: 404 });
      await this.#ready(pins.scope);
      if (!this.#terminal || this.#network !== pins.scope || Date.now() >= pins.expires)
        return new Response(null, { status: 404 });
      return new Response(pins.manifest, {
        headers: { "Cache-Control": "no-store", "Content-Type": "application/octet-stream" },
      });
    }
    const network = urlNetwork(path);
    if (network === "") return new Response("no network\n", { status: 400 });
    const offered = req.headers.get("Sec-WebSocket-Protocol")?.split(",") ?? [];
    const transit = offered.some((v) => v.trim() === TRANSIT);
    if (transit && terminal(this.env)?.host !== new URL(req.url).host)
      return new Response(null, { status: 403 });
    const admission = (await this.#ready(network)).admit(
      path,
      {
        remoteAddress: clientAddress(req.headers),
        headers: req.headers,
      },
      transit,
    );
    if (!admission.ok) return new Response(admission.body, { status: admission.status });
    const chosen = transit ? TRANSIT : chooseSubprotocol(offered);
    if (chosen === undefined) {
      admission.cancel();
      return new Response("unsupported subprotocol\n", { status: 400 });
    }
    const [client, server] = Object.values(new WebSocketPair()) as [WebSocket, WebSocket];
    if (transit) {
      // Active circuits cannot hibernate or restore cipher state.
      const path = new SocketPath(server, () => {}, true);
      server.binaryType = "arraybuffer";
      server.accept();
      server.addEventListener("message", (e) => path.message(e.data));
      server.addEventListener("close", () => path.ended("closed"));
      server.addEventListener("error", () => path.ended("error"));
      void admission.serve(path);
      return new Response(null, {
        status: 101,
        webSocket: client,
        headers: { "Sec-WebSocket-Protocol": TRANSIT },
      });
    }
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
    const keypair = await this.#keypair();
    const pins = terminal(this.env);
    if (this.env.TRANSIT_WITHDRAW === network) this.#withdrawn = await this.#withdraw();
    const enabled =
      this.allowsTransit() &&
      pins &&
      pins.scope === network &&
      pins.key.every((v, i) => v === keypair.publicKey[i]) &&
      (await this.#pin(pins.generation, Array.from(pins.id).join(".")));
    this.#terminal = !!enabled;
    const relay = new Relay({
      ...(enabled
        ? { terminal: pins, rememberTransit: (nonce: string) => this.#remember(nonce) }
        : {}),
      domain: s.domain,
      keypair,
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

  // Sixteen bounded buckets keep spent tickets across hibernation.
  // Each waiter holds one of the bounded active circuit slots.
  readonly #writing = new Map<string, Promise<void>>();
  async #remember(nonce: string) {
    const slot = `transit-nonce-${nonce[0]}`;
    const prior = this.#writing.get(slot);
    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    this.#writing.set(slot, next);
    await prior;
    try {
      const old = await this.ctx.storage.get<[string, number][]>(slot);
      const now = Date.now();
      const live = (old ?? []).filter(([, expiry]) => expiry > now);
      if (live.length >= 256 || live.some(([id]) => id === nonce)) return false;
      live.push([nonce, now + 30000]);
      await this.ctx.storage.put(slot, live);
      return true;
    } finally {
      release();
      if (this.#writing.get(slot) === next) this.#writing.delete(slot);
    }
  }

  // Remember the withdrawal even if an older signed manifest is restored.
  async #withdraw() {
    const slot = "transit-generation-v1";
    try {
      const prev = await this.ctx.storage.get<{ generation: bigint; id: string }>(slot);
      if (prev?.id) await this.ctx.storage.put(slot, { generation: prev.generation, id: "" });
      return true;
    } catch {
      return false;
    }
  }

  // Only the per-Network object enforces the persistent deployment floor.
  async #pin(generation: bigint, id: string) {
    const slot = "transit-generation-v1";
    try {
      const prev = await this.ctx.storage.get<{ generation: bigint; id: string }>(slot);
      if (prev && generation <= prev.generation)
        return generation === prev.generation && prev.id === id;
      await this.ctx.storage.put(slot, { generation, id });
      return true;
    } catch {
      return false;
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
