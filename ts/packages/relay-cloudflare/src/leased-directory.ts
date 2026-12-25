import type {
  DiscoveryDirectory,
  DiscoveryEntry,
  DiscoveryNode,
  DiscoveryPut,
  MemoryDiscoveryDirectory,
  SameNetwork,
} from "@openvandra/keywire/relay-server/discovery";

// LEASE_MS is how long a listing lasts unless the Network object holding
// its session renews it, which each object does at every sweep, a minute
// apart: so that the listings of a session that ended unseen (its object
// left memory while it was busy, or failed) lapse.
export const LEASE_MS = 3 * 60_000;

// Kept is a listing as a store keeps it: the entry and when its lease ends,
// in ms.
export interface Kept {
  entry: DiscoveryEntry;
  expires: number;
}

// LeasedDirectory is the one directory of every Network object: listings
// in memory, each on a lease its object renews. Store, if given, hears each
// listing held, renewed or dropped, with its lease's end, so that the
// listings and their leases outlive the object.
export class LeasedDirectory implements DiscoveryDirectory {
  readonly memory: MemoryDiscoveryDirectory;
  readonly #expires = new Map<string, number>();
  readonly #store: ListingStore | undefined;
  readonly #now: () => number;

  constructor(memory: MemoryDiscoveryDirectory, store?: ListingStore, now = Date.now) {
    this.memory = memory;
    this.#store = store;
    this.#now = now;
  }

  // load takes listings kept before, each on the lease it had: one whose
  // lease ended meanwhile is dropped from the store, not taken.
  load(listings: Iterable<[string, Kept]>): void {
    const now = this.#now();
    for (const [session, { entry, expires }] of listings) {
      if (now >= expires || this.memory.putNow(session, entry, now) !== "ok") {
        this.#store?.dropped(session);
        continue;
      }
      this.#expires.set(session, expires);
    }
  }

  async put(
    session: string,
    entry: DiscoveryEntry | undefined,
    nowMs: number,
  ): Promise<DiscoveryPut> {
    this.lapse();
    const put = this.memory.putNow(session, entry, nowMs);
    if (put !== "ok") return put;
    if (entry) {
      const expires = this.#now() + LEASE_MS;
      this.#expires.set(session, expires);
      this.#store?.held(session, { entry, expires });
    } else this.#forget(session);
    return put;
  }

  async drop(session: string): Promise<void> {
    this.memory.dropNow(session);
    this.#forget(session);
  }

  // renew renews the leases of sessions, the ones a Network object holds,
  // at most as many as the directory holds listings.
  async renew(sessions: string[]): Promise<void> {
    if (!Array.isArray(sessions) || sessions.length > this.memory.maxEntries)
      throw new Error("discovery: more sessions renewed than listings held");
    this.lapse();
    const expires = this.#now() + LEASE_MS;
    for (const s of sessions)
      if (typeof s === "string" && this.#expires.has(s)) {
        this.#expires.set(s, expires);
        this.#store?.renewed(s, expires);
      }
  }

  async nearby(from: string, rule: SameNetwork): Promise<DiscoveryNode[]> {
    this.lapse();
    return this.memory.nearbyNow(from, rule);
  }

  async reach(code: string, nowMs: number): Promise<DiscoveryNode | undefined> {
    this.lapse();
    return this.memory.reachNow(code, nowMs);
  }

  // lapse drops the listings whose lease ran out.
  lapse(): void {
    const now = this.#now();
    for (const [session, expires] of this.#expires)
      if (now >= expires) {
        this.memory.dropNow(session);
        this.#forget(session);
      }
  }

  #forget(session: string): void {
    if (this.#expires.delete(session)) this.#store?.dropped(session);
  }
}

// ListingStore keeps the listings a LeasedDirectory holds, with their
// leases' ends.
export interface ListingStore {
  held(session: string, kept: Kept): void;
  renewed(session: string, expires: number): void;
  dropped(session: string): void;
}
