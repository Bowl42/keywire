import type { Stream } from "../mux/stream.ts";

// DISCOVERY_SERVICE is the service on which a Node gives a relay its
// discovery listing (spec/discovery.md).
export const DISCOVERY_SERVICE = 6;

// RELAY_SERVICES are the services a Node opens to a relay, which a Relay
// serves only through RelayConfig.services: the core assigns them, and any
// other service a Node opens to a relay is refused.
export const RELAY_SERVICES: readonly number[] = [DISCOVERY_SERVICE];

// RelayService serves one of the services a Node opens to a relay
// (RelayConfig.services), on the sessions of owners registering their
// Node, as Go's RelayService; keywire/relay-server/discovery implements
// DISCOVERY_SERVICE.
export interface RelayService {
  // registered is told of an owner session as it registers, and again,
  // with the same id, of one a Relay restores under hibernation. It may
  // not block.
  registered(s: RelaySession): void;
  // ended is told, once per Relay, of a session registered was, as it
  // ends, or of a saved one a Relay could not restore. It may not block.
  ended(s: RelaySession): void;
  // serve handles a stream of the service the session opened. It owns st,
  // and must close or reset it.
  serve(s: RelaySession, st: Stream): void;
}

// RelaySession is an owner's session at a Relay, as its services see it:
// the same object for every service, and an id unique to the session, kept
// while the session is saved under hibernation, so that a service keys what
// it holds by it.
export interface RelaySession {
  // id is 32 hex characters drawn for the session.
  readonly id: string;
  // network and node are what the session registered, 32 and 16 bytes.
  readonly network: Uint8Array;
  readonly node: Uint8Array;
  // key is the owner's Noise key, and name its name.
  readonly key: Uint8Array;
  readonly name: string;
  // from is the client address RelayConfig.clientAddr resolved for the
  // session's WebSocket, in its canonical text; "" if none.
  readonly from: string;
  // since is when it registered, in ms.
  readonly since: number;
  // restored is whether a Relay restored the session under hibernation,
  // when a service may hold what it gave before.
  readonly restored: boolean;
  // credentials returns a copy of the records the owner proved itself with
  // in its handshake, which admit it in an empty roster of its Network.
  credentials(): Uint8Array[];
}

// RelayRequest is the HTTP request of a dial, or of any request a host
// hands a relay module, as RelayConfig.clientAddr reads it.
export interface RelayRequest {
  // remoteAddress is the address of the peer the host took the request
  // from, without a port; "" if the host knows none.
  readonly remoteAddress: string;
  // headers are the request's; get joins a repeated header's values with
  // ", ", as fetch's Headers do.
  readonly headers: { get(name: string): string | null };
}
