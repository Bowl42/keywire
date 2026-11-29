// The directory of a relay's discovery: the listings in force, which the
// relay side puts and the lookups read. MemoryDiscoveryDirectory holds them
// in memory; a host that keeps its sessions in instances of their own (a
// Worker's objects, say) implements DiscoveryDirectory where they all
// reach it.
import { type SameNetwork, sameNetwork } from "./addr.ts";

// MAX_NEARBY bounds the Nodes one nearby answer lists.
export const MAX_NEARBY = 16;

// DiscoveryNode is a Node a lookup finds: what a browser needs to knock on
// it. Ids and key are lowercase hex.
export interface DiscoveryNode {
  network: string;
  node: string;
  key: string;
  name: string;
  // networkName is the name its listing proved; "" for none.
  networkName: string;
  // info is its listing's, the application's.
  info: Uint8Array;
}

// DiscoveryEntry is a listing in force for one session.
export interface DiscoveryEntry extends DiscoveryNode {
  // from is the session's client address, canonical; "" for none, which
  // is never listed nearby.
  from: string;
  // since is when the session registered, in ms: nearby lists the most
  // recent first.
  since: number;
  nearby: boolean;
  // reach is the listing's code, "" for none, live until reachUntil (ms).
  reach: string;
  reachUntil: number;
}

// DiscoveryPut is a directory's answer to a listing: in force, refused as
// its code is another session's live one, or refused as the directory is
// full (the Node is told BUSY, and tries again later).
export type DiscoveryPut = "ok" | "collision" | "full";

// DiscoveryDirectory holds the listings of every session a relay's
// discovery serves, keyed by RelaySession.id. A DiscoveryService makes each
// session's calls one after the other, in the order the session's events
// came, and a directory applies them in the order made.
export interface DiscoveryDirectory {
  // put puts entry in force for session, whole, or with undefined
  // withdraws its listing; unless entry's reach is another session's code
  // live at nowMs, when it answers "collision" and changes nothing.
  put(session: string, entry: DiscoveryEntry | undefined, nowMs: number): Promise<DiscoveryPut>;
  // drop forgets session's listing, as the session ends.
  drop(session: string): Promise<void>;
  // nearby lists at most MAX_NEARBY Nodes whose listing has nearby,
  // registered from from's network by rule, most recently registered
  // first.
  nearby(from: string, rule: SameNetwork): Promise<DiscoveryNode[]>;
  // reach finds the Node whose code is code and live at nowMs.
  reach(code: string, nowMs: number): Promise<DiscoveryNode | undefined>;
}

export interface MemoryDirectoryOptions {
  // maxEntries bounds the listings held, 1 to 2^20; past it a new one is
  // "full". Default 65536.
  maxEntries?: number;
}

// MemoryDiscoveryDirectory is a directory in memory, applying each call
// as it is made.
export class MemoryDiscoveryDirectory implements DiscoveryDirectory {
  readonly maxEntries: number;
  readonly #entries = new Map<string, DiscoveryEntry>();
  readonly #codes = new Map<string, string>();

  constructor(opts: MemoryDirectoryOptions = {}) {
    const max = opts.maxEntries ?? 0;
    if (!Number.isSafeInteger(max) || max < 0 || max > 1 << 20)
      throw new Error("discovery: maxEntries is 1 to 2^20");
    this.maxEntries = max === 0 ? 1 << 16 : max;
  }

  // size counts the listings held.
  get size(): number {
    return this.#entries.size;
  }

  async put(
    session: string,
    entry: DiscoveryEntry | undefined,
    nowMs: number,
  ): Promise<DiscoveryPut> {
    return this.putNow(session, entry, nowMs);
  }

  // putNow is put, applied before it returns.
  putNow(session: string, entry: DiscoveryEntry | undefined, nowMs: number): DiscoveryPut {
    if (entry?.reach) {
      const other = this.#codes.get(entry.reach);
      const held = other === undefined ? undefined : this.#entries.get(other);
      if (other !== session && held && held.reach === entry.reach && nowMs < held.reachUntil)
        return "collision";
    }
    if (entry && !this.#entries.has(session) && this.#entries.size >= this.maxEntries)
      return "full";
    this.dropNow(session);
    if (!entry) return "ok";
    this.#entries.set(session, copy(entry));
    if (entry.reach) this.#codes.set(entry.reach, session);
    return "ok";
  }

  async drop(session: string): Promise<void> {
    this.dropNow(session);
  }

  // dropNow is drop, applied before it returns.
  dropNow(session: string): void {
    const held = this.#entries.get(session);
    if (!held) return;
    if (held.reach && this.#codes.get(held.reach) === session) this.#codes.delete(held.reach);
    this.#entries.delete(session);
  }

  async nearby(from: string, rule: SameNetwork): Promise<DiscoveryNode[]> {
    return this.nearbyNow(from, rule);
  }

  nearbyNow(from: string, rule: SameNetwork): DiscoveryNode[] {
    const found: DiscoveryEntry[] = [];
    for (const e of this.#entries.values())
      if (e.nearby && sameNetwork(rule, from, e.from)) found.push(e);
    found.sort((a, b) => b.since - a.since);
    return found.slice(0, MAX_NEARBY).map(nodeOf);
  }

  async reach(code: string, nowMs: number): Promise<DiscoveryNode | undefined> {
    return this.reachNow(code, nowMs);
  }

  reachNow(code: string, nowMs: number): DiscoveryNode | undefined {
    const session = this.#codes.get(code);
    const held = session === undefined ? undefined : this.#entries.get(session);
    if (!held || held.reach !== code) return undefined;
    if (nowMs >= held.reachUntil) {
      this.#codes.delete(code);
      return undefined;
    }
    return nodeOf(held);
  }

  // entries returns a copy of every listing held, by session.
  entries(): [string, DiscoveryEntry][] {
    return [...this.#entries].map(([s, e]) => [s, copy(e)]);
  }
}

function copy(e: DiscoveryEntry): DiscoveryEntry {
  return { ...e, info: e.info.slice() };
}

function nodeOf(e: DiscoveryEntry): DiscoveryNode {
  return {
    network: e.network,
    node: e.node,
    key: e.key,
    name: e.name,
    networkName: e.networkName,
    info: e.info.slice(),
  };
}
