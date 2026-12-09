import {
  type Conn,
  FIRST_EXTENSION_SERVICE,
  LAST_EXTENSION_SERVICE,
  openExtensionStream,
  type StreamOptions,
} from "./conn.ts";
import { KeywireError } from "./errors.ts";
import type { Stream } from "./mux/stream.ts";
import type { Bytes } from "./noise/crypto.ts";
import type { Role } from "./roster/types.ts";

// Extension serves one extension service on the connections between a
// Network's admitted devices; a Client accepts no guests. Pass it to a
// Client as one of ClientOptions.extensions, as Go's keywire.Extension to
// New. A guest speaks extensions to a Node over its GuestConn
// (openExtensionStream, acceptExtensionStream).
export interface Extension {
  // service is the service it claims, FIRST_EXTENSION_SERVICE to
  // LAST_EXTENSION_SERVICE, one extension each.
  service: number;
  // attach, if set, is called once as the Client is made, last, after it
  // has checked all of its options, with its static key and a RoleFeed of
  // this device's own role for this extension alone; no connection reaches
  // the extension before every attach has returned. What it throws fails
  // the Client, which then ends every feed it made, so extensions already
  // attached see theirs end.
  attach?: (a: Attachment) => void;
  // serve takes a stream of the service the peer opened, while both
  // devices are admitted; it owns stream, and must close or reset it. A
  // stream opened otherwise is refused before serve sees it. Required.
  serve: (link: ExtensionLink, stream: Stream) => void;
  // connected, if set, is told of each connection to an admitted device as
  // the Client takes it up, or at its first stream if the device was
  // admitted only later; before serve sees any of its streams. It may not
  // block.
  connected?: (link: ExtensionLink) => void;
  // ended, if set, is told as a connection connected was told of ends.
  ended?: (link: ExtensionLink) => void;
}

// ExtensionLink is one connection to a device, as an extension sees it.
export interface ExtensionLink {
  // peer is the device's static key.
  readonly peer: Bytes;
  // dialer says this device made the connection.
  readonly dialer: boolean;
  // roles are the roles this device and the peer hold in the Network now,
  // or undefined unless both are admitted.
  roles(): { local: Role; remote: Role } | undefined;
  // primary says new streams to the device take this connection now, as
  // Go's Conn.Primary; others are extra paths, such as alternates being
  // measured. A link that does not say is its device's only one.
  primary?(): boolean;
  // overdue says the connection has been silent past its idle timeout and
  // is kept only for the streams it carries (Limits.keptIdleTimeoutMs):
  // new work should take another. A link that does not say never is.
  overdue?(): boolean;
  // openStream opens a stream of the extension's service; it throws
  // "not-extension" unless both devices are admitted, as Go's
  // OpenExtensionStream. options.compress asks for compression.
  openStream(options?: StreamOptions): Stream;
}

// Attachment is what a Client hands an extension as it attaches it.
export interface Attachment {
  // self is the Client's static key.
  self: Bytes;
  // role is this device's own role, from the roster the Client admits by;
  // one feed for this extension alone.
  role: RoleFeed;
}

// RoleState is a RoleFeed's view of this device's own role, as Go's.
export interface RoleState {
  role: Role | "none";
  // generation is 1 at attach and rises on every change of role, at most
  // MAX_GENERATION.
  generation: number;
  // ownerSince is the generation at which the device last became an owner:
  // 1 if it was one at attach, 0 if never.
  ownerSince: number;
  // admittedSince is the generation at which it last became admitted, as
  // an owner or a member: 1 if it was at attach, 0 if never.
  admittedSince: number;
  // roster is 1 at attach and rises by one on every change to which
  // devices the roster admits, or in what role or standing, so an
  // extension can check its peers again; at most MAX_GENERATION.
  roster: number;
  // closed is set once the feed has ended, and never cleared.
  closed: boolean;
}

// MAX_GENERATION bounds a RoleFeed's generations and roster counts, as
// Go's MaxGeneration: a change that would pass it ends the feed instead.
export const MAX_GENERATION = Number.MAX_SAFE_INTEGER;

// MAX_ROLE_LISTENERS bounds the listeners of one RoleFeed.
export const MAX_ROLE_LISTENERS = 16;

// RoleFeed is one extension's view of this device's own role in the
// Network. The Client makes one for each extension with attach before
// attaching any; it ends when the Client closes, when its constructor fails
// after making it, or when its generation or roster count would pass
// MAX_GENERATION.
export interface RoleFeed {
  state(): RoleState;
  // onChange calls f after each change, coalesced: at most one call is
  // queued per listener, and state() read in it has every change before
  // it. At most MAX_ROLE_LISTENERS listen at once, past which it throws
  // RangeError; the returned function removes f. When the feed ends each
  // listener is called a last time, with state().closed true, then all are
  // removed; onChange on an ended feed throws "closed".
  onChange(f: () => void): () => void;
}

// RoleFeeds are the feeds a Client made, which it updates and ends.
export class RoleFeeds {
  readonly #feeds: Feed[] = [];
  // admissions is the digest of whom the roster admitted when the feeds
  // last took it.
  #admissions = "";

  constructor(readonly onError: (e: unknown) => void) {}

  get size(): number {
    return this.#feeds.length;
  }

  make(role: Role | undefined, admissions: string): RoleFeed {
    this.#admissions = admissions;
    const f = new Feed(role ?? "none", this.onError);
    this.#feeds.push(f);
    return f;
  }

  // set has every feed take role, and raises their roster count if
  // admissions differ from those last taken.
  set(role: Role | undefined, admissions: string): void {
    const changed = admissions !== this.#admissions;
    this.#admissions = admissions;
    for (const f of this.#feeds) f.set(role ?? "none", changed);
  }

  end(): void {
    for (const f of this.#feeds) f.end();
  }
}

class Feed implements RoleFeed {
  #state: RoleState;
  readonly #listeners = new Map<() => void, { queued: boolean }>();

  constructor(
    role: Role | "none",
    readonly onError: (e: unknown) => void,
  ) {
    this.#state = {
      role,
      generation: 1,
      ownerSince: role === "owner" ? 1 : 0,
      admittedSince: role === "none" ? 0 : 1,
      roster: 1,
      closed: false,
    };
  }

  state(): RoleState {
    return { ...this.#state };
  }

  onChange(f: () => void): () => void {
    if (this.#state.closed) throw new KeywireError("closed", "role feed");
    if (this.#listeners.size >= MAX_ROLE_LISTENERS && !this.#listeners.has(f))
      throw new RangeError(`keywire: at most ${MAX_ROLE_LISTENERS} listeners of a role feed`);
    this.#listeners.set(f, { queued: false });
    return () => this.#listeners.delete(f);
  }

  set(role: Role | "none", admissions = false): void {
    const s = this.#state;
    if (s.closed || (s.role === role && !admissions)) return;
    if (
      (s.role !== role && s.generation >= MAX_GENERATION) ||
      (admissions && s.roster >= MAX_GENERATION)
    ) {
      this.end();
      return;
    }
    const generation = s.role === role ? s.generation : s.generation + 1;
    this.#state = {
      role,
      generation,
      ownerSince: role === "owner" && s.role !== role ? generation : s.ownerSince,
      admittedSince: role !== "none" && s.role === "none" ? generation : s.admittedSince,
      roster: admissions ? s.roster + 1 : s.roster,
      closed: false,
    };
    for (const [f, l] of this.#listeners) {
      if (l.queued) continue;
      l.queued = true;
      queueMicrotask(() => {
        l.queued = false;
        if (this.#listeners.get(f) === l && !this.#state.closed) this.#call(f);
      });
    }
  }

  end(): void {
    if (this.#state.closed) return;
    this.#state = { ...this.#state, closed: true };
    const listeners = [...this.#listeners.keys()];
    this.#listeners.clear();
    for (const f of listeners) this.#call(f);
  }

  #call(f: () => void): void {
    try {
      f();
    } catch (e) {
      this.onError(e);
    }
  }
}

// checkExtensions refuses extensions that do not claim one extension
// service each, or lack serve. It attaches none: the Client does, last.
export function checkExtensions(extensions: readonly Extension[]): void {
  const claimed = new Set<number>();
  for (const e of extensions) {
    const s = e.service;
    if (!Number.isInteger(s) || s < FIRST_EXTENSION_SERVICE || s > LAST_EXTENSION_SERVICE)
      throw new RangeError(
        `keywire: extension service ${s} is not one of ${FIRST_EXTENSION_SERVICE} to ${LAST_EXTENSION_SERVICE}`,
      );
    if (claimed.has(s)) throw new Error(`keywire: extension service ${s} is claimed twice`);
    if (typeof e.serve !== "function") throw new Error("keywire: an extension needs serve");
    claimed.add(s);
  }
}

// attachExtensions makes a feed for each extension with attach, from feeds,
// then attaches them in order. If one throws, every feed ends, and what it
// threw is thrown.
export function attachExtensions(
  extensions: readonly Extension[],
  self: Bytes,
  feeds: RoleFeeds,
  role: Role | undefined,
  admissions: string,
): void {
  const made = extensions.map((e) => (e.attach ? feeds.make(role, admissions) : undefined));
  try {
    for (const [i, e] of extensions.entries()) e.attach?.({ self: self.slice(), role: made[i]! });
  } catch (e) {
    feeds.end();
    throw e;
  }
}

// extensionLink is conn as extension e sees it.
export function extensionLink(
  conn: Conn,
  e: Extension,
  dialer: boolean,
  roles: () => { local: Role; remote: Role } | undefined,
  primary?: () => boolean,
): ExtensionLink {
  const peer = conn.peer.slice();
  return {
    peer,
    dialer,
    roles,
    ...(primary && { primary }),
    overdue: () => conn.overdue,
    openStream: (options?: StreamOptions) => {
      if (!roles()) throw new KeywireError("not-extension", "the peer is not admitted");
      const st = openExtensionStream(conn, e.service, options);
      st.peer = peer;
      return st;
    },
  };
}
