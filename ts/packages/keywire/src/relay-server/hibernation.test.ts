import { bytesToHex } from "@noble/hashes/utils.js";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { openServiceStream } from "../conn.ts";
import { dialViaRelay } from "../forward.ts";
import type { MsgPath } from "../msg-path.ts";
import { type Bytes, generateKeypair, type Keypair } from "../noise/crypto.ts";
import { dialRelay } from "../relay.ts";
import { TEST_APP } from "../test-app.ts";
import { Relay } from "./relay.ts";
import { DISCOVERY_SERVICE, type RelayService, type RelaySession } from "./service.ts";
import type { RelayPath, SavedRelaySession } from "./session.ts";
import { type Cleanup, forward, nodeAt, now, openAt, world } from "./test-relay.ts";
import type { TerminalPins } from "./transit-policy.ts";

const cleanup: Cleanup = [];
beforeEach(() => vi.spyOn(Date, "now").mockReturnValue(now));
afterEach(() => {
  for (const c of cleanup.splice(0).reverse()) c.close();
  vi.restoreAllMocks();
});

// Held is one Relay's path to a socket; once the socket is handed to
// another Relay, it hears nothing more and closing it leaves the socket.
class Held implements RelayPath {
  readonly #socket: Socket;
  #inbox: Bytes[] = [];
  #waiter: (() => void) | undefined;
  #closed = false;

  constructor(socket: Socket) {
    this.#socket = socket;
  }

  push(b: Bytes): void {
    this.#inbox.push(b);
    this.#wake();
  }

  async read(): Promise<Bytes> {
    for (;;) {
      const b = this.tryRead();
      if (b) return b;
      await new Promise<void>((resolve) => (this.#waiter = resolve));
    }
  }

  tryRead(): Bytes | undefined {
    if (this.#closed) throw new Error("closed");
    return this.#inbox.shift();
  }

  send(b: Bytes): void {
    if (this.#socket.held === this) this.#socket.remote.send(b);
  }

  get pending(): number {
    return 0;
  }

  close(): void {
    this.#closed = true;
    if (this.#socket.held === this) this.#socket.remote.close();
    this.#wake();
  }

  set onError(_: (err: Error) => void) {}

  #wake(): void {
    const w = this.#waiter;
    this.#waiter = undefined;
    w?.();
  }
}

// Socket is a dial its host keeps open while the Relay that served it
// leaves memory, with what it last saved of the session.
class Socket {
  readonly remote: MsgPath;
  held: Held;
  saved: SavedRelaySession | undefined;

  constructor(remote: MsgPath) {
    this.remote = remote;
    this.held = new Held(this);
    void this.#pump().catch(() => this.held.close());
  }

  async #pump(): Promise<void> {
    for (;;) {
      const m = await this.remote.read();
      this.held.push(m);
    }
  }

  // handOff gives the socket a path for the next Relay.
  handOff(): Held {
    this.held = new Held(this);
    return this.held;
  }
}

// host serves Relays as a hibernating host does: their sockets outlive
// them, and keep the last state saved of each session.
function host(
  keypair: Keypair,
  services?: ReadonlyMap<number, RelayService>,
  terminal?: TerminalPins,
) {
  const sockets: Socket[] = [];
  const hibernation = {
    save(path: RelayPath, saved: SavedRelaySession | undefined) {
      const socket = sockets.find((s) => s.held === path);
      if (socket) socket.saved = saved;
    },
  };
  const relay = () => {
    const r = new Relay({
      keypair,
      hibernation,
      ...(terminal ? { terminal } : {}),
      ...(services ? { services } : {}),
    });
    cleanup.push(r);
    return r;
  };
  const wrap = (path: RelayPath) => {
    const socket = new Socket(path);
    sockets.push(socket);
    return socket.held;
  };
  // wake brings the sessions back in a new Relay, as after hibernation.
  const wake = async () => {
    const next = relay();
    for (const s of sockets) {
      const path = s.handOff();
      if (s.saved) await next.restore(path, s.saved);
      else path.close();
    }
    return next;
  };
  return { sockets, relay, wrap, wake };
}

test("a Relay that left memory goes on with its idle sessions and carries a member to its Node", async () => {
  const w = await world();
  const h = host(await generateKeypair());
  const before = h.relay();
  await nodeAt(before, w.network, w.remote, w.nodeCredentials, cleanup, undefined, h.wrap);
  const node = h.sockets[0]!;
  await vi.waitFor(() => expect(node.saved).toBeDefined());

  const after = await h.wake();
  expect(after.node(bytesToHex(w.network), bytesToHex(w.nodeId))).toBeDefined();
  openAt(after, cleanup);
  const via = await dialRelay("wss://relay.test/", {
    network: w.network,
    keypair: w.client,
    credentials: w.memberCredentials,
  });
  cleanup.push(via);
  const conn = await dialViaRelay(via, w.nodeId, {
    app: TEST_APP,
    network: w.network,
    keypair: w.client,
    remote: w.remote.publicKey,
  });
  cleanup.push(conn);
  const st = conn.openStream();
  const marker = new TextEncoder().encode("synthetic restored relay marker");
  await st.write(marker);
  expect(await st.read()).toEqual(marker);
});

test("a session busy forwarding is not saved, and is closed rather than restored", async () => {
  const w = await world();
  const h = host(await generateKeypair());
  const relay = h.relay();
  const { conn: nodeConn } = await nodeAt(
    relay,
    w.network,
    w.remote,
    w.nodeCredentials,
    cleanup,
    undefined,
    h.wrap,
  );
  openAt(relay, cleanup);
  const via = await dialRelay("wss://relay.test/", {
    network: w.network,
    keypair: w.client,
    credentials: w.memberCredentials,
  });
  cleanup.push(via);
  const { status } = await forward(via, w.nodeId);
  expect(status).toBe(1);
  const node = h.sockets[0]!;
  await vi.waitFor(() => expect(node.saved).toBeUndefined());

  const after = await h.wake();
  expect(after.node(bytesToHex(w.network), bytesToHex(w.nodeId))).toBeUndefined();
  await expect(nodeConn.closed).resolves.toBeInstanceOf(Error);
});

test("a sweep ends a session silent past its timeout and forgets its Node", async () => {
  const w = await world();
  const h = host(await generateKeypair());
  const relay = h.relay();
  const { conn } = await nodeAt(
    relay,
    w.network,
    w.remote,
    w.nodeCredentials,
    cleanup,
    undefined,
    h.wrap,
  );
  relay.sweep(now + 1_000);
  expect(relay.node(bytesToHex(w.network), bytesToHex(w.nodeId))).toBeDefined();

  vi.spyOn(Date, "now").mockReturnValue(now + 46_000);
  relay.sweep();
  expect(relay.node(bytesToHex(w.network), bytesToHex(w.nodeId))).toBeUndefined();
  await expect(conn.closed).resolves.toBeInstanceOf(Error);
});

// told records what a Relay's services hear.
function told() {
  const heard: string[] = [];
  const sessions: RelaySession[] = [];
  const svc: RelayService = {
    registered: (s) => {
      heard.push(`registered ${s.id}`);
      sessions.push(s);
    },
    ended: (s) => heard.push(`ended ${s.id}`),
    serve: (_, st) => st.reset(0),
  };
  return { heard, sessions, services: new Map([[DISCOVERY_SERVICE, svc]]) };
}

test("a registration is saved with its session, told again as restored, and ended if it is not", async () => {
  const w = await world();
  const t = told();
  const h = host(await generateKeypair(), t.services);
  const before = h.relay();
  await nodeAt(before, w.network, w.remote, w.nodeCredentials, cleanup, undefined, h.wrap);
  const node = h.sockets[0]!;
  await vi.waitFor(() => expect(node.saved?.registration).toBeDefined());
  const first = t.sessions[0]!;
  expect(node.saved!.registration).toEqual({
    id: first.id,
    from: "",
    credentials: w.nodeCredentials,
  });

  await h.wake();
  expect(t.heard).toEqual([`registered ${first.id}`, `registered ${first.id}`]);
  const restored = t.sessions[1]!;
  expect(restored).not.toBe(first);
  expect(restored.credentials()).toEqual(w.nodeCredentials);
  expect(restored.since).toBe(first.since);

  // A Relay that cannot go on with a saved registration ends it.
  const closed = h.relay();
  closed.close();
  expect(await closed.restore(h.sockets[0]!.handOff(), node.saved!)).toBe(false);
  expect(t.heard.at(-1)).toBe(`ended ${first.id}`);
});

test("restores corridor consent only for the same live generation", async () => {
  const w = await world();
  const keypair = await generateKeypair();
  const id = new Uint8Array(32).fill(2);
  const pins = {
    id,
    network: w.network,
    scope: bytesToHex(w.network),
    key: keypair.publicKey,
    first: w.remote.publicKey,
    host: "terminal.test",
    generation: 1n,
    binding: id,
    manifest: id,
    expires: now + 60000,
  };
  const h = host(keypair, undefined, pins);
  const relay = h.relay();
  const { conn } = await nodeAt(
    relay,
    w.network,
    w.remote,
    w.nodeCredentials,
    cleanup,
    undefined,
    h.wrap,
  );
  const st = openServiceStream(conn, 10);
  await st.write(id);
  expect(await st.read()).toEqual(Uint8Array.of(1));
  await st.write(Uint8Array.of(1));
  expect(await st.read()).toEqual(Uint8Array.of(1));
  await st.closeWrite();
  expect(await st.read()).toBeNull();
  await vi.waitFor(() => expect(h.sockets[0]!.saved?.corridor).toEqual(bytesToHex(id)));
  const restored = await h.wake();
  expect(restored.node(pins.scope, bytesToHex(w.nodeId))?.corridor).toEqual(bytesToHex(id));
  pins.id = new Uint8Array(32).fill(3);
  const next = await h.wake();
  const ordinary = next.node(pins.scope, bytesToHex(w.nodeId));
  expect(ordinary).toBeDefined();
  expect(ordinary?.corridor).toBeUndefined();
  await conn.probe(2000);
});
