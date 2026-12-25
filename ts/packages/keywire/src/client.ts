import { bytesToHex } from "@noble/hashes/utils.js";
import {
  type AcceptOptions,
  acceptPath,
  type CompressionMode,
  type Conn,
  compressionModeOf,
  type DialOptions,
  dial,
  type Limits,
  openExtensionStream,
  registerService,
  type StreamOptions,
  serveExtension,
} from "./conn.ts";
import { resolveDomain } from "./domain.ts";
import { KeywireError } from "./errors.ts";
import {
  attachExtensions,
  checkExtensions,
  type Extension,
  type ExtensionLink,
  extensionLink,
  RoleFeeds,
} from "./extension.ts";
import { dialVia } from "./forward.ts";
import { FramedStream } from "./framed-stream.ts";
import type { Compression } from "./mux/codec.ts";
import { GoingAway, SessionClosed } from "./mux/errors.ts";
import { CODE_CANCEL, CODE_REFUSED } from "./mux/frame.ts";
import type { Stream } from "./mux/stream.ts";
import type { Bytes, Keypair } from "./noise/crypto.ts";
import type { NodeLink, NodeTarget } from "./paths/link.ts";
import {
  ALTERNATE_IDLE_MS,
  below,
  EXPLORE_FIRST_MS,
  EXPLORE_MAX_MS,
  faster,
  IN_USE_MS,
  jittered,
  MAX_PATH_DIALS,
  MEASURE_MS,
  type PathRtt,
  type PathRttSettings,
  pathRttSettings,
  RttWindow,
} from "./paths/measured.ts";
import { NodePaths } from "./paths/node-paths.ts";
import { improvesPath, type NodeConnection, type NodePath, pathRank } from "./paths/path.ts";
import type { Dialers } from "./paths/race.ts";
import { type NetworkEvents, watchNetwork } from "./paths/upgrades.ts";
import { RelayHints } from "./relay-hints.ts";
import { maxOwners } from "./roster/limits.ts";
import type { Roster } from "./roster/state.ts";
import { type RosterSync, syncRoster } from "./roster-sync/sync.ts";
import { serveRtc } from "./rtc.ts";

// ClientOptions say which Network a Client connects in, and as what. Only
// app, network, keypair and roster are required.
export interface ClientOptions {
  // app identifies the application, as validApp requires.
  app: string;
  // domain selects the signature namespace; defaults to "keywire".
  domain?: string;
  // network is the 32-byte NetworkID.
  network: Bytes;
  // keypair is this device's static key.
  keypair: Keypair;
  // roster says who is admitted, and where each Node is reached: its
  // endpoints and relays. The Client syncs it with every device it is
  // connected to, sends the records that admit this device with each
  // handshake, and applies those of a device that connects through a Node.
  roster: Roster;
  // saveRoster keeps the roster across runs: it is called, one call at a
  // time and in order, with every record the roster holds after each
  // change roster sync makes to it. A failure goes to onError; the roster
  // keeps the change. Nothing is kept by default.
  saveRoster?: (records: Uint8Array[]) => Promise<void> | void;
  // extensions serve services of their own on the connections between the
  // Network's admitted devices, one service each, as Go's
  // Config.Extensions; none by default.
  extensions?: readonly Extension[];
  // onError is told of what failed in the background, such as saveRoster,
  // or an extension's serve, connected or ended throwing; nothing by
  // default.
  onError?: (error: unknown) => void;
  // limits bound each connection; defaultLimits by default.
  limits?: Limits;
  // dialers replace how each kind of path is dialed, as in tests; the
  // keywire dialers by default.
  dialers?: Partial<Dialers>;
  // stun are host:port addresses of STUN servers asked, besides each
  // relay's, where this device's packets come from beyond its NAT; none
  // by default.
  stun?: string[];
  // events are where network changes are heard: the page's by default;
  // null hears none.
  events?: NetworkEvents | null;
  // passive keeps no connections of this device's own to the Network's
  // Nodes: it is reachable only over the connections it makes on demand,
  // as openStream needs them, which suits a device saving battery. False
  // by default: the Client keeps connected to every owner Node of the
  // roster (at most 32), reconnecting after each loss and moving to better
  // paths. A member is reached by key through the Nodes it is connected
  // to, so a passive one is reached by no one.
  passive?: boolean;
  // retryMinMs and retryMaxMs bound the wait before reconnecting to a
  // Node, which doubles after each failure: 1 s and 30 s by default.
  retryMinMs?: number;
  retryMaxMs?: number;
  // acceptQueue bounds the streams devices opened that acceptStream has
  // not taken, all together, and acceptPerPeer those of each device: 256
  // and 32 by default. Past them, a stream is refused.
  acceptQueue?: number;
  acceptPerPeer?: number;
  // compression registers a stream codec (deflate, from keywire/compress)
  // for this device's connections (DialOptions). None by default: then no
  // stream is compressed and no codec is bundled.
  compression?: Compression;
  // compressionMode chooses what this device compresses of what it sends
  // on its connections: "auto" by default (CompressionMode).
  compressionMode?: CompressionMode;
  // pendingHandshakes bounds the handshakes in progress over the
  // connections Nodes forward to this device, all Nodes together, as Go's
  // Limits.PendingHandshakes: 64 by default. Past it, a forward is reset.
  pendingHandshakes?: number;
  // pathRtt tunes how new streams to a device move between its paths by
  // measured round-trip time (PathRtt, spec/paths.md, Measured paths):
  // while a device is in use, forwarded paths to it are brought up beside
  // the one in use, and new streams move to one measured clearly faster.
  pathRtt?: PathRtt;
}

// PeerState is a device this one is connected to, a Node or a member, and
// how new streams reach it.
export interface PeerState {
  key: Bytes;
  path: NodePath;
  // since is when the connection new streams take was made, in ms since
  // the epoch: it changes when the device is reached again or by a better
  // path.
  since: number;
  // rtt is that connection's smoothed round-trip time in ms, or 0 until
  // measured, as of the call: it changing alone tells no watcher.
  rtt: number;
  // via is what carries a relayed path, the relay's URL, or a forwarded
  // one, the key of the Node it goes through; absent on the others.
  via?: { relay: string } | { carrier: Bytes };
}

// Reaching is a device this one is not connected to and is trying to
// reach: a Node it keeps connected to, or any device a call is connecting
// to now.
export interface Reaching {
  key: Bytes;
  // dialing says an attempt is in progress; otherwise the next is due at
  // retryAtMs, in ms since the epoch.
  dialing: boolean;
  retryAtMs?: number;
  // failures counts the attempts that failed since the device was last
  // connected.
  failures: number;
}

// Incoming is a stream a device opened, and that device's key.
export interface Incoming {
  peer: Bytes;
  stream: Stream;
}

// MAX_DRAINING bounds the connections to one device going away while they
// still carry streams: past it a better path waits, closed, rather than
// cut what they carry.
const MAX_DRAINING = 2;
// ROSTER_DEBOUNCE_MS is how long after a change to the roster the Client
// syncs it with every device it is connected to.
// ADMISSION_CHECK_MS is how often the feeds take this device's role anew,
// as Go's admission check.
const ADMISSION_CHECK_MS = 60_000;

const ROSTER_DEBOUNCE_MS = 500;
// FORWARDED_PER_CONN bounds the connections a Node forwards to this device
// over one connection at once, handshakes included.
const FORWARDED_PER_CONN = 32;

// classChoice is the class rule's choice among a device's usable
// connections: the most direct, and of equal ones the newest.
function classChoice(usable: NodeConnection[]): NodeConnection | undefined {
  let best: NodeConnection | undefined;
  for (const r of usable) if (!best || pathRank(r.path) >= pathRank(best.path)) best = r;
  return best;
}

const hex = (b: Bytes) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const equal = (a: Uint8Array, b: Uint8Array) =>
  a.length === b.length && a.every((x, i) => x === b[i]);

function positive(value: number | undefined, fallback: number, name: string): number {
  const v = value ?? fallback;
  if (!Number.isSafeInteger(v) || v < 1)
    throw new RangeError(`keywire: ${name} must be a positive integer`);
  return v;
}

class Peer {
  current: NodeConnection | undefined;
  since = 0;
  // used is when this device last opened a stream to the device.
  used = 0;
  // chosen says current was chosen by measured round trip, rather than by
  // the class rule.
  chosen = false;
  // rival has been measured clearly faster than current since rivalSince.
  rival: Conn | undefined;
  rivalSince = 0;
  // Forwarded paths are looked for again from exploreAfter, after a wait
  // of exploreWait.
  exploreAfter = 0;
  exploreWait = EXPLORE_FIRST_MS;
  dialing: { promise: Promise<Conn>; demand: number } | undefined;
  kept = false;
  // conns are every connection to the device until it closes, made by
  // either side, and how each reaches it.
  readonly conns = new Map<Conn, NodeConnection>();
  retryMs = 0;
  retry: ReturnType<typeof setTimeout> | undefined;
  retryAt = 0;
  failures = 0;
  constructor(
    readonly key: Bytes,
    readonly link: NodeLink,
  ) {}
}

// Client keeps this device's connections to the devices of its Network:
// Nodes, at their endpoints, through other Nodes and through relays, and
// members, through the Nodes it is connected to, which also bring it the
// connections other devices make to it. An application opens streams to a
// device by its key and accepts those devices open; which connection
// carries them, and when a better one replaces it, is the Client's to
// decide. It syncs the roster with every device it is connected to, and
// runs the application's extensions on those connections: it is the
// TypeScript counterpart of Go's Network, for devices that sign nothing.
export class Client {
  readonly #opts: ClientOptions;
  readonly #relayHints: RelayHints;
  readonly #paths: NodePaths;
  readonly #peers = new Map<string, Peer>();
  readonly #queues = new Map<string, Incoming[]>();
  readonly #turns: string[] = [];
  readonly #takers: { resolve: (i: Incoming) => void; reject: (e: unknown) => void }[] = [];
  readonly #watchers = new Set<(peers: PeerState[], reaching: Reaching[]) => void>();
  readonly #unwatch: () => void;
  readonly #retryMin: number;
  readonly #retryMax: number;
  readonly #acceptQueue: number;
  readonly #acceptPerPeer: number;
  // pending counts the forwarded handshakes in progress, at most
  // #pendingHandshakes.
  readonly #pending = { active: 0 };
  readonly #pendingHandshakes: number;
  // dialed are the connections this device made, the only ones it has go
  // away.
  readonly #dialed = new WeakSet<Conn>();
  readonly #rtcSetups = { active: 0 };
  readonly #extensions: readonly Extension[];
  // syncs are the roster syncs of the connections the Client keeps.
  readonly #syncs = new Map<Conn, RosterSync>();
  // feeds are the extensions' RoleFeeds; standing checks them every
  // ADMISSION_CHECK_MS, as a member's standing lapses with no roster
  // change.
  readonly #feeds: RoleFeeds;
  readonly #standing: ReturnType<typeof setInterval> | undefined;
  #saving: Promise<void> = Promise.resolve();
  #push: ReturnType<typeof setTimeout> | undefined;
  #queued = 0;
  #moved = false;
  #closed = false;
  readonly #pathRtt: PathRttSettings;
  // #measured is what the Client measured of each connection it keeps,
  // and when that last carried new streams, or was made.
  readonly #measured = new WeakMap<Conn, { rtts: RttWindow; used: number }>();
  // #measuring runs #measurePaths while a device is in use or has several
  // paths.
  #measuring: ReturnType<typeof setInterval> | undefined;
  #pathDials = 0;
  readonly #pathAbort = new AbortController();

  constructor(opts: ClientOptions) {
    if (resolveDomain(opts.domain) !== opts.roster.domain)
      throw new Error("keywire: roster domain mismatch");
    compressionModeOf(opts);
    this.#opts = opts;
    this.#relayHints = new RelayHints(opts.roster);
    this.#extensions = [...(opts.extensions ?? [])];
    checkExtensions(this.#extensions);
    this.#retryMin = positive(opts.retryMinMs, 1000, "retryMinMs");
    this.#retryMax = positive(opts.retryMaxMs, 30_000, "retryMaxMs");
    if (this.#retryMax < this.#retryMin)
      throw new RangeError("keywire: retryMaxMs must not be below retryMinMs");
    this.#acceptQueue = positive(opts.acceptQueue, 256, "acceptQueue");
    this.#acceptPerPeer = positive(opts.acceptPerPeer, 32, "acceptPerPeer");
    this.#pendingHandshakes = positive(opts.pendingHandshakes, 64, "pendingHandshakes");
    this.#pathRtt = pathRttSettings(opts.pathRtt);
    this.#paths = new NodePaths(opts.dialers, opts.stun);
    this.#unwatch =
      opts.events === null ? () => {} : watchNetwork(() => this.#networkChanged(), opts.events);
    // Attaching is last, before any connection: an attach that throws
    // leaves nothing behind.
    this.#feeds = new RoleFeeds((e) => this.#opts.onError?.(e));
    try {
      attachExtensions(
        this.#extensions,
        opts.keypair.publicKey,
        this.#feeds,
        this.#selfRole(),
        this.#extensions.some((e) => e.attach) ? this.#admissions() : "",
      );
    } catch (e) {
      this.#unwatch();
      this.#paths.close();
      throw e;
    }
    if (this.#feeds.size)
      this.#standing = setInterval(() => this.#updateFeeds(), ADMISSION_CHECK_MS);
    this.#keepNodes();
  }

  // #selfRole is the role the roster admits this device with now.
  #selfRole() {
    return this.#opts.roster.admitted(this.#opts.keypair.publicKey, Date.now())?.role;
  }

  // #admissions is a digest of whom the roster admits now, and in what role
  // and standing: owners by key and conflict, members by key, expiry and
  // application, services by key, Node, expiry, conflict and application.
  #admissions(): string {
    const r = this.#opts.roster;
    const now = Date.now();
    let d = "";
    for (const o of r.owners()) d += `o${bytesToHex(o.noiseKey)}${o.conflict ? 1 : 0}`;
    for (const m of r.members(now))
      d += `m${bytesToHex(m.noiseKey)}.${m.expiresMs}.${m.app ?? ""};`;
    for (const s of r.services(now))
      d += `s${bytesToHex(s.noiseKey)}.${bytesToHex(s.nodeId)}.${s.expiresMs}.${s.conflict ? 1 : 0}.${s.app};`;
    return d;
  }

  // #updateFeeds has the feeds take this device's role and whom the roster
  // admits now.
  #updateFeeds(): void {
    if (this.#feeds.size) this.#feeds.set(this.#selfRole(), this.#admissions());
  }

  // connect connects to the device with key at a WebSocket URL learned
  // outside the roster, such as where it paired, for openStream to use, as
  // Go's Network.Connect. The connection stays only if it is the first to
  // the device or a better path than the one in use.
  async connect(url: string, key: Bytes, signal?: AbortSignal): Promise<void> {
    const peer = this.#peer(key);
    const conn = await (this.#opts.dialers?.direct ?? dial)(url, {
      ...this.#dialOptions(peer.key),
      ...(signal && { signal }),
    });
    const result: NodeConnection = { conn, path: "direct" };
    if (this.#closed || (peer.current && !improvesPath(peer.current, result))) {
      conn.close();
      if (this.#closed) throw new KeywireError("closed", "client");
      return;
    }
    peer.link.accepted(result);
    this.#adopt(peer, result);
  }

  // syncRoster waits for a complete roster exchange with the device with
  // key, over the best connection to it, connecting first as openStream
  // does. The Client syncs the roster on its own as it changes; this is
  // for a caller that needs the device's records now.
  async syncRoster(key: Bytes, signal?: AbortSignal): Promise<void> {
    const conn = await this.#connect(this.#peer(key), signal);
    const sync = this.#syncs.get(conn);
    if (!sync) throw new KeywireError("closed", "connection");
    await sync.sync();
  }

  // ready resolves once the device with key is connected, connecting if
  // need be; signal ends the wait, not the attempt, which others may share.
  async ready(key: Bytes, signal?: AbortSignal): Promise<void> {
    await this.#connect(this.#peer(key), signal);
  }

  // openStream opens a stream to the device with key over the best
  // connection to it, connecting first if there is none: a Node at its
  // endpoints, through other Nodes and through its relays; a member through
  // the Nodes this device is connected to, the first that holds it.
  // options.compress asks for the stream to be compressed (StreamOptions).
  async openStream(key: Bytes, signal?: AbortSignal, options?: StreamOptions): Promise<Stream> {
    const peer = this.#peer(key);
    this.#use(peer);
    for (let attempt = 0; ; attempt++) {
      const conn = await this.#connect(peer, signal);
      try {
        return conn.openStream(options);
      } catch (e) {
        // It went away, or ended, between choosing it and opening on it.
        if (attempt >= 2 || !(e instanceof GoingAway || e instanceof SessionClosed)) throw e;
        if (peer.current?.conn === conn) this.#lost(peer, conn);
      }
    }
  }

  // openExtensionStream opens a stream of an extension service to the
  // device with key, over the best connection to it, connecting first if
  // there is none, as openStream does. This Client must run an extension
  // of service, and both devices must be admitted. Each call chooses
  // again, so a caller opening a stream per request follows the device
  // across path changes.
  async openExtensionStream(
    key: Bytes,
    service: number,
    signal?: AbortSignal,
    options?: StreamOptions,
  ): Promise<Stream> {
    if (!this.#extensions.some((e) => e.service === service))
      throw new KeywireError("not-extension", `service ${service}`);
    const peer = this.#peer(key);
    this.#use(peer);
    for (let attempt = 0; ; attempt++) {
      const conn = await this.#connect(peer, signal);
      if (!this.#roles(peer.key))
        throw new KeywireError("not-extension", "the peer is not admitted");
      try {
        const st = openExtensionStream(conn, service, options);
        st.peer = conn.peer.slice();
        return st;
      } catch (e) {
        if (attempt >= 2 || !(e instanceof GoingAway || e instanceof SessionClosed)) throw e;
        if (peer.current?.conn === conn) this.#lost(peer, conn);
      }
    }
  }

  // acceptStream resolves with the next stream a device opened, taking
  // each device's in turn. At most acceptQueue calls wait at once.
  acceptStream(signal?: AbortSignal): Promise<Incoming> {
    if (this.#closed) return Promise.reject(new KeywireError("closed", "client"));
    signal?.throwIfAborted();
    const next = this.#take();
    if (next) return Promise.resolve(next);
    if (this.#takers.length >= this.#acceptQueue)
      return Promise.reject(new RangeError("keywire: too many acceptStream calls waiting"));
    const { promise, resolve, reject } = Promise.withResolvers<Incoming>();
    const taker = { resolve, reject };
    this.#takers.push(taker);
    const abort = () => {
      const i = this.#takers.indexOf(taker);
      if (i >= 0) this.#takers.splice(i, 1);
      reject(signal!.reason);
    };
    signal?.addEventListener("abort", abort, { once: true });
    return promise.finally(() => signal?.removeEventListener("abort", abort));
  }

  // peers are the devices connected now.
  peers(): PeerState[] {
    const out: PeerState[] = [];
    for (const peer of this.#peers.values()) {
      const c = peer.current;
      if (!c) continue;
      const state: PeerState = {
        key: peer.key.slice(),
        path: c.path,
        since: peer.since,
        rtt: c.conn.rtt(),
      };
      if (c.path === "relayed" && c.relay !== undefined) state.via = { relay: c.relay };
      else if (c.path === "forwarded" && c.carrier) state.via = { carrier: c.carrier.peer.slice() };
      out.push(state);
    }
    return out;
  }

  // reaching are the devices not connected that the Client is trying to
  // reach now.
  reaching(): Reaching[] {
    const out: Reaching[] = [];
    for (const peer of this.#peers.values()) {
      if (peer.current) continue;
      if (peer.dialing) out.push({ key: peer.key.slice(), dialing: true, failures: peer.failures });
      else if (peer.retry)
        out.push({
          key: peer.key.slice(),
          dialing: false,
          retryAtMs: peer.retryAt,
          failures: peer.failures,
        });
    }
    return out;
  }

  // watch calls f with peers and reaching now and after each change,
  // several changes in one task at once, until the returned function is
  // called.
  watch(f: (peers: PeerState[], reaching: Reaching[]) => void): () => void {
    this.#watchers.add(f);
    f(this.peers(), this.reaching());
    return () => this.#watchers.delete(f);
  }

  close(): void {
    if (this.#closed) return;
    this.#closed = true;
    this.#unwatch();
    clearInterval(this.#standing);
    clearInterval(this.#measuring);
    this.#pathAbort.abort();
    this.#feeds.end();
    this.#watchers.clear();
    for (const peer of this.#peers.values()) {
      clearTimeout(peer.retry);
      peer.link.close();
      for (const conn of peer.conns.keys()) conn.close();
    }
    this.#paths.close();
    clearTimeout(this.#push);
    for (const queue of this.#queues.values()) for (const i of queue) i.stream.reset(CODE_REFUSED);
    this.#queues.clear();
    for (const taker of this.#takers.splice(0)) taker.reject(new KeywireError("closed", "client"));
  }

  // #keepNodes keeps connected to the owner Nodes of the roster, at most
  // maxOwners, unless the Client is passive, and stops keeping those the
  // roster no longer has.
  #keepNodes(): void {
    if (this.#opts.passive || this.#closed) return;
    const self = this.#opts.keypair.publicKey;
    const nodes = new Map<string, Bytes>();
    for (const o of this.#opts.roster.owners()) {
      if (nodes.size >= maxOwners) break;
      const key = new Uint8Array(o.noiseKey);
      if (!o.conflict && !equal(key, self)) nodes.set(hex(key), key);
    }
    for (const [id, peer] of this.#peers) {
      if (!peer.kept || nodes.has(id)) continue;
      peer.kept = false;
      clearTimeout(peer.retry);
      peer.retry = undefined;
      if (peer.current) this.#retire(peer, peer.current.conn);
      else this.#changed();
    }
    for (const key of nodes.values()) {
      const peer = this.#peer(key);
      if (peer.kept) continue;
      peer.kept = true;
      if (!peer.current) this.#reconnect(peer);
    }
  }

  #peer(key: Bytes): Peer {
    if (this.#closed) throw new KeywireError("closed", "client");
    if (equal(key, this.#opts.keypair.publicKey)) throw new KeywireError("self");
    const id = hex(key);
    let peer = this.#peers.get(id);
    if (!peer) {
      const remote = key.slice();
      const link = this.#paths.link({
        target: () => this.#target(remote),
        dialOptions: () => this.#dialOptions(remote),
        via: () => this.#carriers(id),
        live: () => this.#peers.get(id)?.current?.conn,
        better: () => void this.#upgrade(this.#peers.get(id)!),
        measure: (result) => this.#measure(this.#peers.get(id)!, result),
      });
      peer = new Peer(remote, link);
      this.#peers.set(id, peer);
    }
    return peer;
  }

  #target(key: Bytes): NodeTarget {
    const { roster } = this.#opts;
    const owner = roster.owners().find((o) => equal(o.noiseKey, key));
    // A service is reached as an owner is, though not one for #offers.
    const node = owner ?? roster.services(Date.now()).find((s) => equal(s.noiseKey, key));
    if (node?.conflict) throw new KeywireError("conflicted-node", hex(key));
    if (node)
      return {
        endpoints: node.endpoints,
        relays: this.#relayHints.urls(key, node.relays),
        node: new Uint8Array(node.nodeId),
        offer: this.#offers(key, node === owner),
      };
    // As Go, which may hold a guest by a key its roster lacks: a device
    // not connected that the roster does not admit is unreachable for now.
    if (roster.admitted(key, Date.now())?.role !== "member")
      throw new KeywireError(
        "unreachable",
        `${hex(key)} is not connected, and no device the roster admits`,
      );
    return {
      endpoints: [],
      relays: [],
      offer: this.#offers(key, false),
      stunRelays: this.#relayUrls(),
    };
  }

  // #isNode says the roster has key as an owner Node, not in conflict.
  #isNode(key: Bytes): boolean {
    return this.#opts.roster.owners().some((o) => !o.conflict && equal(o.noiseKey, key));
  }

  // #offers says this device offers the peer-to-peer path to remote, rather
  // than answering its offer: a device that is no Node offers to a Node,
  // and of two Nodes or two other devices the one with the lower key.
  #offers(remote: Bytes, remoteNode: boolean): boolean {
    const self = this.#opts.keypair.publicKey;
    const selfNode = this.#isNode(self);
    if (selfNode !== remoteNode) return !selfNode;
    for (let i = 0; i < self.length; i++) {
      if (self[i] !== remote[i]) return self[i]! < remote[i]!;
    }
    return false;
  }

  #acceptOptions(): AcceptOptions {
    const { app, domain, network, keypair, roster, limits, compression, compressionMode } =
      this.#opts;
    return {
      ...(compression && { compression }),
      ...(compressionMode && { compressionMode }),
      app,
      ...(domain !== undefined && { domain }),
      network,
      keypair,
      roster,
      ...(limits && { limits }),
    };
  }

  #dialOptions(remote: Bytes): DialOptions {
    const { app, domain, network, keypair, limits, roster, compression, compressionMode } =
      this.#opts;
    return {
      ...(compression && { compression }),
      ...(compressionMode && { compressionMode }),
      app,
      ...(domain !== undefined && { domain }),
      network,
      keypair,
      remote,
      ...(limits && { limits }),
      credentials: roster.credentials(keypair.publicKey, Date.now()),
    };
  }

  // #roles are the roles this device and the device with key hold now, or
  // undefined unless both are admitted.
  #roles(key: Bytes) {
    const now = Date.now();
    const local = this.#opts.roster.admitted(this.#opts.keypair.publicKey, now)?.role;
    const remote = this.#opts.roster.admitted(key, now)?.role;
    return local && remote ? { local, remote } : undefined;
  }

  // #rosterChanged keeps the roster roster sync changed, keeps connected
  // to the Nodes it now has, and syncs it with every device a debounce
  // after the last change.
  #rosterChanged(records: Uint8Array[]): void {
    const save = this.#opts.saveRoster;
    if (save)
      this.#saving = this.#saving
        .then(() => save(records))
        .catch((e: unknown) => this.#opts.onError?.(e));
    this.#updateFeeds();
    this.#keepNodes();
    clearTimeout(this.#push);
    this.#push = setTimeout(() => {
      for (const sync of this.#syncs.values()) void sync.sync().catch(() => {});
    }, ROSTER_DEBOUNCE_MS);
  }

  // #serveNetwork runs roster sync and the extensions on conn, a
  // connection to peer, until it ends; dialer says this device made it.
  #serveNetwork(peer: Peer, conn: Conn, dialer: boolean): void {
    const sync = syncRoster(conn, this.#opts.roster, (records) => this.#rosterChanged(records), {
      initiate: dialer,
    });
    this.#syncs.set(conn, sync);
    this.#relayHints.attach(conn, this.#opts.keypair.publicKey, peer.key);
    const links: [Extension, ExtensionLink][] = this.#extensions.map((e) => [
      e,
      extensionLink(
        conn,
        e,
        dialer,
        () => this.#roles(peer.key),
        () => peer.current?.conn === conn,
      ),
    ]);
    // The extensions are told of the connection once both devices are
    // admitted, as it starts or at its first stream, and of its end if
    // they were told of it.
    // What an extension throws goes to onError: it fails neither the
    // connection nor the others.
    let told = false;
    const tell = () => {
      if (told || !this.#roles(peer.key)) return;
      told = true;
      for (const [e, link] of links) this.#guard(() => e.connected?.(link));
    };
    for (const [e, link] of links) {
      serveExtension(conn, e.service, (stream) => {
        if (this.#closed || !link.roles()) {
          stream.reset(CODE_REFUSED);
          return;
        }
        tell();
        if (!this.#guard(() => e.serve(link, stream))) stream.reset(CODE_CANCEL);
      });
    }
    tell();
    void conn.closed.then(() => {
      this.#syncs.delete(conn);
      if (told) for (const [e, link] of links) this.#guard(() => e.ended?.(link));
    });
  }

  // #guard runs f, an application's, and reports whether it returned: what
  // it throws goes to onError.
  #guard(f: () => void): boolean {
    try {
      f();
      return true;
    } catch (e) {
      this.#opts.onError?.(e);
      return false;
    }
  }

  // #carriers are the connections to other Nodes a connection to the
  // device id may be forwarded through: none a Node forwarded, which no
  // Node forwards again. A relayed one serves, as the target may be
  // registered at no relay this client reaches.
  #carriers(id: string): Conn[] {
    const out: Conn[] = [];
    for (const [other, peer] of this.#peers) {
      const path = peer.current?.path;
      if (other === id || !path || path === "forwarded") continue;
      if (this.#isNode(peer.key)) out.push(peer.current!.conn);
    }
    return out;
  }

  // #connect returns the connection new streams to peer take, making one
  // if there is none; callers share an attempt in progress. demand is
  // whether the caller will use the connection, as reconnecting to a kept
  // Node does not: a connection made after the Node stopped being kept
  // that no caller asked for goes away.
  async #connect(peer: Peer, signal?: AbortSignal, demand = true): Promise<Conn> {
    signal?.throwIfAborted();
    if (peer.current) return peer.current.conn;
    let attempt = peer.dialing;
    if (!attempt) {
      const made = { promise: Promise.resolve() as Promise<unknown> as Promise<Conn>, demand: 0 };
      made.promise = (async () => {
        this.#target(peer.key);
        let result: NodeConnection;
        try {
          // A Node no path reaches, or a member no Node holds, is
          // "unreachable", wrapping why the last path failed.
          result = await peer.link.connect();
        } catch (e) {
          if (this.#closed) throw new KeywireError("closed", "client");
          peer.failures++;
          throw e;
        }
        peer.failures = 0;
        if (this.#closed) {
          result.conn.close();
          throw new KeywireError("closed", "client");
        }
        this.#adopt(peer, result);
        if (!peer.kept && made.demand === 0) this.#retire(peer, result.conn);
        return result.conn;
      })();
      // Cleared once settled, whatever the attempt threw and when.
      const clear = () => {
        if (peer.dialing === made) peer.dialing = undefined;
        this.#changed();
      };
      made.promise.then(clear, clear);
      peer.dialing = attempt = made;
      this.#changed();
    }
    if (demand) attempt.demand++;
    if (!signal) return attempt.promise;
    const { promise, reject } = Promise.withResolvers<Conn>();
    const abort = () => reject(signal.reason);
    signal.addEventListener("abort", abort, { once: true });
    return Promise.race([attempt.promise, promise]).finally(() =>
      signal.removeEventListener("abort", abort),
    );
  }

  // #upgrade takes the better path the link found, unless the connection
  // it would replace is gone meanwhile or too much is going away already.
  async #upgrade(peer: Peer): Promise<void> {
    let result: NodeConnection;
    try {
      result = await peer.link.connect();
    } catch {
      return; // The connection in use stays.
    }
    const old = peer.current;
    const busy = [...peer.conns.keys()].filter(
      // One silent, kept only for what it carries, holds nothing back.
      (c) => c.goingAway && c.streams() > 0 && !c.overdue && c !== old?.conn,
    ).length;
    if (this.#closed || !old || busy + (old.conn.streams() > 0 ? 1 : 0) > MAX_DRAINING) {
      result.conn.close();
      return;
    }
    this.#adopt(peer, result);
  }

  // #adopt makes result the connection new streams to peer take, and has
  // the one before go away if this device made it. accepted says the peer
  // made result.
  #adopt(peer: Peer, result: NodeConnection, accepted = false): void {
    const old = peer.current;
    peer.current = result;
    peer.since = Date.now();
    peer.failures = 0;
    peer.chosen = false;
    peer.rival = undefined;
    if (!accepted) this.#dialed.add(result.conn);
    this.#track(peer, result);
    if (accepted) peer.link.accepted(result);
    peer.link.connected();
    if (old && old.conn !== result.conn && !this.#keepsAlternate(peer, old))
      this.#retire(peer, old.conn);
    this.#changed();
  }

  // #track serves the streams and services of a connection to peer until
  // it closes.
  #track(peer: Peer, result: NodeConnection): void {
    const { conn } = result;
    if (peer.conns.has(conn)) return;
    peer.conns.set(conn, result);
    this.#measured.set(conn, { rtts: new RttWindow(), used: Date.now() });
    void this.#serve(peer, conn);
    this.#serveNetwork(peer, conn, this.#dialed.has(conn));
    // As Go, on every connection: whether the peer is an owner, and so may
    // forward, is asked of each stream.
    this.#serveForwarded(result);
    if (!this.#isNode(peer.key)) {
      serveRtc(
        conn,
        () => ({
          ...this.#acceptOptions(),
          relays: this.#relayUrls(),
          ...(this.#opts.stun && { stun: this.#opts.stun }),
          setups: this.#rtcSetups,
        }),
        (accepted) => this.#accepted(accepted, { conn: accepted, path: "peer-to-peer" }),
      );
    }
    void conn.wentAway.then(() => {
      if (peer.current?.conn === conn) this.#lost(peer, conn);
    });
    // Silent past idleTimeoutMs, kept only for the streams it carries
    // (keptIdleTimeoutMs), it takes no new stream: those go another path
    // while it waits for its own to come back. This device's goes away,
    // to end once what it carries does.
    conn.onOverdue(() => {
      this.#lost(peer, conn);
      if (this.#dialed.has(conn)) conn.goAway();
    });
    void conn.closed.then(() => {
      peer.conns.delete(conn);
      if (peer.current?.conn === conn) this.#lost(peer, conn);
    });
  }

  // #relayUrls are the relays of the Network's Nodes, whose STUN servers
  // an answer asks.
  #relayUrls(): string[] {
    return [...new Set(this.#opts.roster.owners().flatMap((o) => o.relays))];
  }

  // #serveForwarded takes the connections the device at the other end of
  // carrier forwards to this device while it is an owner, unless a Node
  // forwarded carrier itself: at most FORWARDED_PER_CONN at once over
  // carrier, each until it or carrier ends, and at most pendingHandshakes
  // handshakes at once over all carriers.
  #serveForwarded({ conn: carrier, path }: NodeConnection): void {
    let active = 0;
    registerService(carrier, 3, (stream) => {
      const role = this.#opts.roster.admitted(carrier.peer, Date.now())?.role;
      if (
        this.#closed ||
        role !== "owner" ||
        path === "forwarded" ||
        active >= FORWARDED_PER_CONN ||
        this.#pending.active >= this.#pendingHandshakes
      ) {
        stream.reset(CODE_CANCEL);
        return;
      }
      active++;
      this.#pending.active++;
      // It carries a whole connection.
      stream.keep();
      acceptPath(new FramedStream(stream), this.#acceptOptions()).then(
        (conn) => {
          this.#pending.active--;
          void conn.closed.then(() => active--);
          void carrier.closed.then(() => conn.close());
          this.#accepted(conn, { conn, path: "forwarded", carrier });
        },
        () => {
          this.#pending.active--;
          active--;
        },
      );
    });
  }

  // #accepted keeps a connection another device made to this one: it
  // carries new streams if none does, or if it is a better path.
  #accepted(conn: Conn, result: NodeConnection): void {
    if (this.#closed || equal(conn.peer, this.#opts.keypair.publicKey)) {
      conn.close();
      return;
    }
    const peer = this.#peer(conn.peer);
    if (!peer.current || improvesPath(peer.current, result)) this.#adopt(peer, result, true);
    else this.#track(peer, result);
  }

  // #retire stops new streams taking conn, and has it go away if this
  // device made it: it ends once its streams do. One the peer made is the
  // peer's to retire.
  #retire(peer: Peer, conn: Conn): void {
    if (peer.current?.conn === conn) {
      peer.current = undefined;
      peer.link.disconnected();
      this.#changed();
    }
    if (this.#dialed.has(conn)) conn.goAway();
  }

  // #use notes that this device opens a stream to peer, which has its
  // paths measured.
  #use(peer: Peer): void {
    if (this.#pathRtt.disabled) return;
    peer.used = Date.now();
    this.#measuring ??= setInterval(() => this.#measurePaths(), MEASURE_MS);
  }

  // #inUse says this device opened a stream to peer within IN_USE_MS.
  #inUse(peer: Peer, now = Date.now()): boolean {
    return !this.#pathRtt.disabled && now - peer.used < IN_USE_MS;
  }

  // #measure keeps result, an indirect path the link found of no better
  // class than the one in use, as an alternate to be measured, if there is
  // room for it.
  #measure(peer: Peer, result: NodeConnection): boolean {
    if (this.#closed) return false;
    this.#dialed.add(result.conn);
    if (!this.#keepsAlternate(peer, result)) return false;
    this.#track(peer, result);
    return true;
  }

  // #keepsAlternate says result, which new streams to peer do not take,
  // stays as an alternate rather than going away: an indirect connection
  // this device made, while it uses peer, within pathRtt.alternates.
  #keepsAlternate(peer: Peer, result: NodeConnection): boolean {
    if (!this.#alternate(result) || !this.#inUse(peer)) return false;
    // As Go: the alternates below the class rule's choice, the one new
    // streams take among them.
    const usable = [...peer.conns.values()].filter((r) => !r.conn.goingAway);
    const anchor = classChoice(usable);
    let mine = 0;
    for (const r of usable) {
      if (r.conn !== result.conn && r !== anchor && this.#alternate(r)) mine++;
    }
    return mine < this.#pathRtt.alternates;
  }

  // #alternate says result is an indirect connection this device made
  // that is not going away: forwarded, or relayed (only this device
  // retires those it makes to a device, as it runs no owner Node).
  #alternate(result: NodeConnection): boolean {
    return pathRank(result.path) < 3 && this.#dialed.has(result.conn) && !result.conn.goingAway;
  }

  // #measurePaths takes each device's new round-trip samples, has new
  // streams move to a path measured clearly faster for long enough,
  // releases idle alternates, and looks for forwarded paths to devices in
  // use with room for them. It stops once no device is in use or has
  // several paths.
  #measurePaths(): void {
    if (this.#closed) return;
    const now = Date.now();
    const s = this.#pathRtt;
    let busy = false;
    for (const peer of this.#peers.values()) {
      const usable: NodeConnection[] = [];
      for (const [conn, result] of peer.conns) {
        this.#measured.get(conn)?.rtts.take(conn.rttSample());
        if (!conn.goingAway) usable.push(result);
      }
      const inUse = this.#inUse(peer, now);
      if (peer.chosen && !inUse) {
        // Unused for long, the choice lapses and the alternates idle out;
        // a device in use again is looked at at once.
        peer.exploreAfter = 0;
        peer.exploreWait = EXPLORE_FIRST_MS;
        this.#lapse(peer, usable);
      }
      const cur = peer.current;
      if (!cur) continue;
      const measured = this.#measured.get(cur.conn);
      if (measured) measured.used = now;
      busy ||= inUse || peer.chosen;
      if (inUse && usable.length > 1) {
        busy = true;
        for (const r of usable) r.conn.measure(2 * MEASURE_MS);
      }
      if (inUse) this.#compare(peer, cur, usable, now);
      const anchor = classChoice(usable);
      let mine = 0;
      for (const r of usable) {
        // The one new streams take counts too, but is not let go.
        if (r === anchor || !this.#alternate(r)) continue;
        const used = this.#measured.get(r.conn)?.used ?? 0;
        if (
          r !== peer.current &&
          now - used >= s.windowMs + ALTERNATE_IDLE_MS &&
          r.conn.streams() === 0
        ) {
          r.conn.goAway();
          continue;
        }
        mine++;
        busy = true;
      }
      if (inUse) this.#explore(peer, mine, usable, now);
    }
    if (!busy) {
      clearInterval(this.#measuring);
      this.#measuring = undefined;
    }
  }

  // #compare has new streams to peer move from cur to the fastest of
  // usable once it has been measured clearly faster than cur through the
  // window.
  #compare(peer: Peer, cur: NodeConnection, usable: NodeConnection[], now: number): void {
    const slow = this.#measured.get(cur.conn)?.rtts.estimate();
    let best: NodeConnection | undefined;
    let fast = 0;
    if (slow !== undefined) {
      for (const r of usable) {
        const rtt = this.#measured.get(r.conn)?.rtts.estimate();
        if (r !== cur && rtt !== undefined && (!best || rtt < fast)) {
          best = r;
          fast = rtt;
        }
      }
    }
    if (!best || slow === undefined || !faster(this.#pathRtt, fast, slow)) {
      peer.rival = undefined;
      return;
    }
    if (peer.rival !== best.conn) {
      peer.rival = best.conn;
      peer.rivalSince = now;
      return;
    }
    if (now - peer.rivalSince < this.#pathRtt.windowMs) return;
    // New streams move; those open stay where they are. The link looks
    // for no better path meanwhile: this one was measured better.
    peer.rival = undefined;
    peer.exploreWait = EXPLORE_FIRST_MS;
    peer.current = best;
    peer.since = now;
    peer.chosen = true;
    const measured = this.#measured.get(best.conn);
    if (measured) measured.used = now;
    peer.link.accepted(best);
    peer.link.disconnected();
    this.#changed();
  }

  // #lapse has new streams to peer go back to the class rule's choice.
  #lapse(peer: Peer, usable: NodeConnection[]): void {
    peer.chosen = false;
    peer.rival = undefined;
    const next = classChoice(usable);
    if (!next || next === peer.current) return;
    const old = peer.current;
    const measured = old && this.#measured.get(old.conn);
    if (measured) measured.used = Date.now();
    peer.current = next;
    peer.since = Date.now();
    peer.link.accepted(next);
    peer.link.connected();
    this.#changed();
  }

  // #explore dials peer through the Nodes reached fastest, other than
  // those its paths already go through, as many as it has room for
  // alternates, each reached faster than would be clearly faster than the
  // path in use: a path through a Node takes at least the round trip to
  // it.
  #explore(peer: Peer, mine: number, usable: NodeConnection[], now: number): void {
    const s = this.#pathRtt;
    const cur = peer.current;
    if (!cur || now < peer.exploreAfter || mine >= s.alternates) return;
    const slow = this.#measured.get(cur.conn)?.rtts.estimate();
    if (slow === undefined) return;
    const limit = below(s, slow);
    if (limit <= 0) return;
    const avoid = new Set(usable.flatMap((r) => (r.carrier ? [r.carrier] : [])));
    const vias = this.#carriers(hex(peer.key))
      .filter((c) => !avoid.has(c))
      .map((c) => ({ c, rtt: this.#measured.get(c)?.rtts.estimate() ?? c.rtt() }))
      .filter((v) => v.rtt > 0 && v.rtt < limit)
      .sort((a, b) => a.rtt - b.rtt)
      .slice(0, s.alternates - mine);
    peer.exploreAfter = now + jittered(peer.exploreWait);
    peer.exploreWait = Math.min(2 * peer.exploreWait, EXPLORE_MAX_MS);
    const dial = this.#opts.dialers?.forwarded ?? dialVia;
    for (const via of vias) {
      if (this.#pathDials >= MAX_PATH_DIALS) return;
      this.#pathDials++;
      dial(via.c, { ...this.#dialOptions(peer.key), signal: this.#pathAbort.signal })
        .then(
          (conn) => {
            if (this.#closed) {
              conn.close();
              return;
            }
            // Within the bound, whatever else came meanwhile.
            const result: NodeConnection = { conn, path: "forwarded", carrier: via.c };
            this.#dialed.add(conn);
            if (this.#keepsAlternate(peer, result)) this.#track(peer, result);
            else conn.close();
          },
          () => {},
        )
        .finally(() => this.#pathDials--);
    }
  }

  // #lost forgets a connection that new streams can no longer take; another
  // that the peer made and that is still up takes them instead.
  #lost(peer: Peer, conn: Conn): void {
    if (peer.current?.conn !== conn) return;
    // A connection that lasted starts the waits over; one that keeps
    // failing soon after it is made does not.
    if (Date.now() - peer.since >= this.#retryMax) peer.retryMs = 0;
    peer.current = undefined;
    peer.link.disconnected();
    this.#changed();
    let next: NodeConnection | undefined;
    // Those this device made and has not retired, as alternates, serve
    // too.
    for (const [other, result] of peer.conns) {
      if (other === conn || other.goingAway || other.overdue) continue;
      if (!next || improvesPath(next, result)) next = result;
    }
    if (next) this.#adopt(peer, next, true);
    else if (peer.kept) this.#reconnect(peer);
  }

  // #reconnect connects a kept Node after the retry wait, doubling it after
  // each failure.
  #reconnect(peer: Peer): void {
    if (this.#closed || !peer.kept || peer.retry || peer.current) return;
    const wait = peer.retryMs * (0.8 + Math.random() * 0.4);
    peer.retryMs = Math.min(Math.max(peer.retryMs * 2, this.#retryMin), this.#retryMax);
    peer.retryAt = Date.now() + Math.round(wait);
    peer.retry = setTimeout(() => {
      peer.retry = undefined;
      this.#connect(peer, undefined, false).catch(() => this.#reconnect(peer));
    }, wait);
    this.#changed();
  }

  #networkChanged(): void {
    void this.#paths.probeRelays(3000).catch(() => {});
    for (const peer of this.#peers.values()) {
      peer.link.networkChanged();
      if (peer.current) {
        // A path that died with the network fails its probe, and closes.
        void peer.current.conn.probe(3000).catch(() => {});
        peer.link.upgrade();
      } else if (peer.kept) {
        clearTimeout(peer.retry);
        peer.retry = undefined;
        peer.retryMs = 0;
        this.#reconnect(peer);
      }
    }
  }

  // #serve passes the streams the device opens on conn to acceptStream.
  async #serve(peer: Peer, conn: Conn): Promise<void> {
    const id = hex(peer.key);
    for (;;) {
      let stream: Stream;
      try {
        stream = await conn.acceptStream();
      } catch {
        return;
      }
      const incoming = { peer: peer.key.slice(), stream };
      const taker = this.#takers.shift();
      if (taker) {
        taker.resolve(incoming);
        continue;
      }
      let queue = this.#queues.get(id);
      if (
        this.#closed ||
        this.#queued >= this.#acceptQueue ||
        (queue?.length ?? 0) >= this.#acceptPerPeer
      ) {
        stream.reset(CODE_REFUSED);
        continue;
      }
      if (!queue) {
        queue = [];
        this.#queues.set(id, queue);
        this.#turns.push(id);
      }
      queue.push(incoming);
      this.#queued++;
    }
  }

  // #take is the next device's oldest queued stream, if any.
  #take(): Incoming | undefined {
    const id = this.#turns.shift();
    if (id === undefined) return undefined;
    const queue = this.#queues.get(id)!;
    const next = queue.shift()!;
    this.#queued--;
    if (queue.length) this.#turns.push(id);
    else this.#queues.delete(id);
    return next;
  }

  #changed(): void {
    if (this.#moved) return;
    this.#moved = true;
    queueMicrotask(() => {
      this.#moved = false;
      if (this.#closed) return;
      const peers = this.peers();
      const reaching = this.reaching();
      for (const f of this.#watchers) f(peers, reaching);
    });
  }
}
