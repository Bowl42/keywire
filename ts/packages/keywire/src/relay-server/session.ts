import type { Conn, SavedConn } from "../conn.ts";
import type { MsgPath } from "../msg-path.ts";
import type { RelayPeer } from "./admission.ts";
import type { Limits } from "./config.ts";
import type { RelaySession } from "./service.ts";

// RelayPath is the message path of one dial, as the host accepted it.
export interface RelayPath extends MsgPath {
  // closeReplaced, where the path can say why, closes it telling the other
  // end that a newer registration of its Node took over; close() after it
  // does nothing.
  closeReplaced?(): void;
}

// SessionState is one admitted dialer; the counts change only on the
// Relay's turn.
export interface SessionState {
  corridor?: string;
  conn: Conn;
  path: RelayPath;
  network: string;
  peer: RelayPeer;
  // since is when the session began, in ms.
  since: number;
  forwards: number;
  incoming: number;
  // pairs counts devices let in to pair with this Node since pairsSince.
  pairs: number;
  pairsSince: number;
  // registration is the session as RelayConfig.services know it, for an
  // owner registering its Node at a Relay serving any; ended, once they
  // were told of its end.
  registration?: Registration;
  ended?: boolean;
}

// Registration is an owner's registration as a Relay's services see it.
export class Registration implements RelaySession {
  readonly id: string;
  readonly network: Uint8Array;
  readonly node: Uint8Array;
  readonly key: Uint8Array;
  readonly name: string;
  readonly from: string;
  readonly since: number;
  readonly restored: boolean;
  readonly #credentials: Uint8Array[];

  constructor(
    fields: Omit<RelaySession, "credentials" | "id" | "restored"> & { id?: string },
    credentials: Uint8Array[],
  ) {
    this.id = fields.id ?? drawId();
    this.network = fields.network.slice();
    this.node = fields.node.slice();
    this.key = fields.key.slice();
    this.name = fields.name;
    this.from = fields.from;
    this.since = fields.since;
    // Only a saved registration comes with its id.
    this.restored = fields.id !== undefined;
    this.#credentials = credentials.map((r) => r.slice());
  }

  credentials(): Uint8Array[] {
    return this.#credentials.map((r) => r.slice());
  }

  // saved is the registration as a host keeps it under hibernation.
  saved(): SavedRegistration {
    return { id: this.id, from: this.from, credentials: this.credentials() };
  }
}

function drawId(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
}

// SavedRegistration is what a saved session keeps of its registration.
export interface SavedRegistration {
  id: string;
  from: string;
  credentials: Uint8Array[];
}

// SavedRelaySession is an idle session as its host keeps it while the Relay
// is out of memory.
export interface SavedRelaySession {
  corridor?: string;
  conn: SavedConn;
  network: string;
  peer: RelayPeer;
  since: number;
  pairs: number;
  pairsSince: number;
  // registration is kept for a Relay serving RelayConfig.services.
  registration?: SavedRegistration;
}

// RelayHibernation is the host of a Relay it may drop from memory while
// every session is idle, restoring them in a new Relay after: save hears a
// session's state each time it settles, undefined while it is busy, which
// then cannot be restored.
export interface RelayHibernation {
  save(path: RelayPath, saved: SavedRelaySession | undefined): void;
}

// RelayCore is what a session's services need of their Relay.
export interface RelayCore {
  readonly limits: Limits;
  readonly closed: boolean;
  node(network: string, node: string): SessionState | undefined;
  log(event: string, network: string): void;
}
