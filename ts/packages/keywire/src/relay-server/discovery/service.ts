import { bytesToHex } from "@noble/hashes/utils.js";
import { normalizeReach } from "../../discovery/reach.ts";
import { CODE_CANCEL } from "../../mux/frame.ts";
import type { Stream } from "../../mux/stream.ts";
import { Roster } from "../../roster/state.ts";
import type { RelayRequest, RelayService, RelaySession } from "../service.ts";
import { addrText, contains, normal, parseAddr } from "./addr.ts";
import {
  type DiscoveryDirectory,
  type DiscoveryEntry,
  MemoryDiscoveryDirectory,
} from "./directory.ts";
import {
  answer,
  type LookupRequest,
  nodeJSON,
  nodesJSON,
  reachBody,
  readBody,
  text,
} from "./http.ts";
import {
  DiscoveryStatus,
  decodeListing,
  emptyListing,
  encodeResult,
  FrameInvalid,
  MAX_LISTING,
  reader,
  readFrame,
} from "./listing.ts";
import { type DiscoveryOptions, type Limits, type Settings, settings } from "./options.ts";

// local is what a DiscoveryService keeps of a session: whether a listing
// stream is open, and the listings served since since, a minute at most.
interface Local {
  s: RelaySession;
  streaming: boolean;
  listings: number;
  since: number;
}

interface Counts {
  reach: number;
  nearby: number;
}

// DiscoveryService is the relay side of discovery (spec/discovery.md), as
// Go's discovery.Relay: give it to a Relay as RelayConfig.services's
// DISCOVERY_SERVICE, its clientAddr as RelayConfig.clientAddr, and hand its
// fetch the requests for /nearby and /reach. Its directory holds the
// listings; the rate limits and the HTTP requests in flight are its own.
export class DiscoveryService implements RelayService {
  readonly limits: Limits;
  readonly directory: DiscoveryDirectory;
  readonly #s: Settings;
  readonly #now: () => number;
  readonly #sessions = new Map<string, Local>();
  #slots = 0;
  #window = 0;
  readonly #counts = new Map<string, Counts>();
  // calls counts the directory calls not yet settled, those the service
  // stopped waiting for among them; tails holds, per session, its last
  // directory call not yet settled, which the session's next waits for.
  #calls = 0;
  readonly #tails = new Map<string, Promise<unknown>>();
  // reserved are the sessions holding a unit of limits.listedSessions for
  // their calls and the drop at their end, from their first put until that
  // drop settles; lookups counts the lookups' calls not yet settled. The
  // lookups are at most limits.lookupCalls.
  readonly #reserved = new Set<string>();
  #lookups = 0;

  constructor(opts: DiscoveryOptions = {}) {
    this.#s = settings(opts);
    this.limits = this.#s.limits;
    this.directory = opts.directory ?? new MemoryDiscoveryDirectory();
    this.#now = opts.now ?? Date.now;
  }

  // slots counts the HTTP requests holding a slot.
  get slots(): number {
    return this.#slots;
  }

  // calls counts the directory calls not yet settled.
  get calls(): number {
    return this.#calls;
  }

  // reserved counts the sessions holding a unit of limits.listedSessions.
  get reserved(): number {
    return this.#reserved.size;
  }

  // sessions are the ids of the sessions registered.
  sessions(): string[] {
    return [...this.#sessions.keys()];
  }

  // registered takes a session. One a Relay restored may hold a listing
  // given before: it reserves a unit if one is free, so that its end drops
  // it; if none is, its listing is left to the directory's own expiry (a
  // lease, on Cloudflare) unless it gives one again.
  registered(s: RelaySession): void {
    const held = this.#sessions.get(s.id);
    if (held) held.s = s;
    else this.#sessions.set(s.id, { s, streaming: false, listings: 0, since: 0 });
    if (s.restored) this.#reserve(s.id);
  }

  // ended drops the session's listing once its calls before have settled,
  // so that a put the service stopped waiting for, settling late, is
  // dropped after it rather than left in force; the session's unit is
  // freed once the drop settles. A session that reserved none gave no
  // listing here, and nothing is dropped; one restored, or one this
  // service never saw register (a saved session its Relay could not go on
  // with), may hold one from before, and reserves a unit for its drop if
  // one is free.
  ended(s: RelaySession): void {
    this.#sessions.delete(s.id);
    if (!this.#reserved.has(s.id) && !(s.restored && this.#reserve(s.id))) return;
    const before = this.#tails.get(s.id);
    const drop = () => this.directory.drop(s.id);
    void this.#session(s.id, before ? () => before.then(drop) : drop)
      .catch(() => {})
      .finally(() => this.#reserved.delete(s.id));
  }

  // reserve takes a unit for session, if it holds none and one is free.
  #reserve(session: string): boolean {
    if (this.#reserved.has(session)) return true;
    if (this.#reserved.size >= this.limits.listedSessions) return false;
    this.#reserved.add(session);
    return true;
  }

  // session makes a directory call of session's, its last until it
  // settles.
  #session<T>(session: string, f: () => Promise<T>): Promise<T> {
    const p = this.#call(f);
    const tail = p.catch(() => {});
    this.#tails.set(session, tail);
    void tail.then(() => {
      if (this.#tails.get(session) === tail) this.#tails.delete(session);
    });
    return p;
  }

  // call makes a directory call, counted until it settles.
  #call<T>(f: () => Promise<T>): Promise<T> {
    this.#calls++;
    let p: Promise<T>;
    try {
      p = Promise.resolve(f());
    } catch (e) {
      p = Promise.reject(e);
    }
    void p.then(
      () => this.#calls--,
      () => this.#calls--,
    );
    return p;
  }

  serve(s: RelaySession, st: Stream): void {
    const now = this.#now();
    const l = this.#sessions.get(s.id);
    if (!l) {
      st.reset(CODE_CANCEL);
      return;
    }
    if (now - l.since >= 60_000) {
      l.since = now;
      l.listings = 0;
    }
    if (l.streaming || l.listings >= this.limits.listingsPerMinute) {
      this.#answer(st, DiscoveryStatus.BUSY);
      return;
    }
    l.streaming = true;
    l.listings++;
    void this.#serve(l, st, now).finally(() => {
      l.streaming = false;
    });
  }

  // serve takes one listing within the listing timeout of the stream's
  // start, its put in the directory included.
  async #serve(l: Local, st: Stream, now: number): Promise<void> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const expired = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new FrameInvalid()), this.limits.listingTimeoutMs);
    });
    expired.catch(() => {});
    try {
      await this.#exchange(l, st, now, expired);
    } finally {
      clearTimeout(timer);
    }
  }

  async #exchange(l: Local, st: Stream, now: number, expired: Promise<never>): Promise<void> {
    let b: Uint8Array;
    try {
      b = await readFrame(reader(st, expired), MAX_LISTING);
    } catch (e) {
      if (e instanceof FrameInvalid) this.#answer(st, DiscoveryStatus.INVALID);
      else st.reset(CODE_CANCEL);
      return;
    }
    const listing = decodeListing(b);
    if (!listing) return this.#answer(st, DiscoveryStatus.INVALID);
    const s = l.s;
    let networkName = "";
    if (listing.nameRecords.length !== 0) {
      const name = verifyName(s, listing.nameRecords, now, this.#s.domain);
      if (name === undefined) return this.#answer(st, DiscoveryStatus.INVALID);
      networkName = name;
    }
    // A listing from a session already gone is refused; the session's
    // drop, if it ends while this put is made, comes after it.
    if (this.#sessions.get(s.id) !== l) return this.#answer(st, DiscoveryStatus.INVALID);
    const entry: DiscoveryEntry | undefined = emptyListing(listing)
      ? undefined
      : {
          network: bytesToHex(s.network),
          node: bytesToHex(s.node),
          key: bytesToHex(s.key),
          name: s.name,
          networkName,
          info: listing.info.slice(),
          from: s.from,
          since: s.since,
          nearby: listing.nearby,
          reach: listing.reach,
          reachUntil: listing.reach ? now + listing.reachTtlMs : 0,
        };
    // A session whose last call has not settled, or a directory with too
    // many calls in flight, is answered BUSY without a call; one not
    // answered by the deadline is too, and the call, left to settle, is
    // counted until it does.
    if (this.#tails.has(s.id) || !this.#reserve(s.id))
      return this.#answer(st, DiscoveryStatus.BUSY);
    let status: DiscoveryStatus;
    try {
      const put = await Promise.race([
        this.#session(s.id, () => this.directory.put(s.id, entry, now)),
        expired,
      ]);
      status =
        put === "ok"
          ? DiscoveryStatus.OK
          : put === "collision"
            ? DiscoveryStatus.COLLISION
            : DiscoveryStatus.BUSY;
    } catch {
      status = DiscoveryStatus.BUSY;
    }
    this.#answer(st, status);
  }

  // answer writes one framed result and closes the stream, within the
  // listing timeout.
  #answer(st: Stream, status: DiscoveryStatus): void {
    const timer = setTimeout(() => st.reset(CODE_CANCEL), this.limits.listingTimeoutMs);
    st.write(encodeResult(status, this.#s.page))
      .then(() => st.close())
      .catch(() => st.reset(CODE_CANCEL))
      .finally(() => clearTimeout(timer));
  }

  // clientAddr resolves the address a request came from, in canonical
  // text: its peer's, or, when that peer is a trusted proxy, the one
  // address the proxy's header gives. A trusted proxy's missing, repeated
  // or invalid header resolves none: it never falls back to the proxy's
  // own address. A Node's dial without one is never listed nearby.
  clientAddr(req: RelayRequest): string | undefined {
    const peer = parseAddr(req.remoteAddress);
    if (!peer) return undefined;
    const p = normal(peer);
    const header = this.#s.clientIPHeader;
    if (header === "" || !this.#s.trustedProxies.some((t) => contains(t, p))) return addrText(p);
    const value = req.headers.get(header);
    if (value === null) return undefined;
    const raw = value.replace(/^[ \t]+|[ \t]+$/g, "");
    if (/[, \t]/.test(raw)) return undefined;
    const a = parseAddr(raw);
    if (a?.zone !== "") return undefined;
    return addrText(normal(a));
  }

  // fetch serves GET /nearby and POST /reach, and their OPTIONS, for the
  // application's pages, matching the request's path as it comes:
  // anything else is 404. remoteAddress is the address of the peer the
  // host took req from, without a port. It serves no page.
  async fetch(req: LookupRequest, remoteAddress: string): Promise<Response> {
    const path = new URL(req.url).pathname;
    if (path === "/nearby") return this.#lookup(req, remoteAddress, "GET");
    if (path === "/reach") return this.#lookup(req, remoteAddress, "POST");
    return text(404, "404 page not found", new Headers());
  }

  // lookup answers one request in the spec's order: the client address, a
  // slot, the rate limit, and only then the body and the lookup.
  async #lookup(
    req: LookupRequest,
    remoteAddress: string,
    method: "GET" | "POST",
  ): Promise<Response> {
    const h = new Headers({ "Cache-Control": "no-store" });
    const origin = req.headers.get("Origin");
    if (origin !== null && this.#s.origins.includes(origin)) {
      h.set("Access-Control-Allow-Origin", origin);
      h.set("Vary", "Origin");
    }
    const from = this.clientAddr({ remoteAddress, headers: req.headers });
    if (from === undefined) return text(400, "bad request", h);
    if (this.#slots >= this.limits.requests) return text(503, "busy", h);
    this.#slots++;
    let held = true;
    const release = () => {
      if (held) this.#slots--;
      held = false;
    };
    // The answer must be taken within the write timeout, after the body's
    // for /reach, or its slot is freed and the answer cut.
    let writeBy = Date.now() + this.limits.writeTimeoutMs;
    try {
      if (req.method === "OPTIONS") {
        h.set("Access-Control-Allow-Methods", method);
        h.set("Access-Control-Allow-Headers", "Content-Type");
        release();
        return new Response(null, { status: 204, headers: h });
      }
      if (req.method !== method) {
        h.set("Allow", `${method}, OPTIONS`);
        return answer(405, "method not allowed\n", h, release, writeBy);
      }
      if (!this.#count(from, method === "POST", this.#now()))
        return answer(429, "busy\n", h, release, writeBy);
      if (method === "GET") {
        const list = await this.#lookupCall(
          () => this.directory.nearby(from, this.#s.sameNetwork),
          writeBy,
        );
        if (list === BUSY) return late(h, release);
        return answer(200, nodesJSON(list), h, release, writeBy);
      }
      writeBy = Date.now() + this.limits.bodyTimeoutMs + this.limits.writeTimeoutMs;
      const body = await readBody(req, this.limits.bodyTimeoutMs);
      const typed = body && reachBody(body);
      if (typed === undefined) return answer(400, "bad request\n", h, release, writeBy);
      const code = normalizeReach(typed);
      // A code's expiry is judged now, after the body.
      const found =
        code === ""
          ? undefined
          : await this.#lookupCall(() => this.directory.reach(code, this.#now()), writeBy);
      if (found === BUSY) return late(h, release);
      if (!found) return answer(404, "not found\n", h, release, writeBy);
      return answer(200, nodeJSON(found), h, release, writeBy);
    } catch (e) {
      release();
      throw e;
    }
  }

  // lookupCall makes a lookup's directory call, answered by deadline (ms,
  // Date.now's clock) or BUSY: so that a directory that does not answer
  // holds no slot past it. Past limits.lookupCalls in flight, BUSY
  // without a call.
  async #lookupCall<T>(f: () => Promise<T>, deadline: number): Promise<T | typeof BUSY> {
    if (this.#lookups >= this.limits.lookupCalls) return BUSY;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const late = new Promise<typeof BUSY>((resolve) => {
      timer = setTimeout(() => resolve(BUSY), Math.max(0, deadline - Date.now()));
    });
    try {
      this.#lookups++;
      const call = this.#call(f).finally(() => this.#lookups--);
      return await Promise.race([call.catch((): typeof BUSY => BUSY), late]);
    } finally {
      clearTimeout(timer);
    }
  }

  // count counts a request from from in the current window, emptying the
  // table as each window starts; false if from is over its limit or the
  // table full.
  #count(from: string, reach: boolean, now: number): boolean {
    if (now - this.#window >= 60_000 || now < this.#window) {
      this.#window = now;
      this.#counts.clear();
    }
    let c = this.#counts.get(from);
    if (!c) {
      if (this.#counts.size >= this.limits.addresses) return false;
      c = { reach: 0, nearby: 0 };
      this.#counts.set(from, c);
    }
    if (reach) {
      if (c.reach >= this.limits.reachPerMinute) return false;
      c.reach++;
    } else {
      if (c.nearby >= this.limits.nearbyPerMinute) return false;
      c.nearby++;
    }
    return true;
  }

  // counted, for tests, is how many addresses the current window counts.
  get counted(): number {
    return this.#counts.size;
  }
}

// BUSY is a directory call that failed, or did not settle in time.
const BUSY: unique symbol = Symbol("busy");

// late answers a lookup whose directory call failed or came too late: 503,
// its slot freed at once, as before a slot is taken, since the call may
// have used up its write deadline.
function late(h: Headers, release: () => void): Response {
  release();
  return text(503, "busy", h);
}

// verifyName checks that records, with the session's credentials, are
// taken whole by an empty roster of its Network, and tells the name they
// prove; undefined if they are not, or prove none.
function verifyName(
  s: RelaySession,
  records: Uint8Array[],
  now: number,
  domain?: string,
): string | undefined {
  try {
    const roster = Roster.open(s.network, [], now, domain);
    const result = roster.apply([...s.credentials(), ...records], now);
    if (result.error || result.results.some((r) => !r.accepted)) return undefined;
    return roster.networkName();
  } catch {
    return undefined;
  }
}
