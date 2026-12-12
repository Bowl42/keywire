import type { Keypair } from "../noise/crypto.ts";
import { RELAY_SERVICES, type RelayRequest, type RelayService } from "./service.ts";
import type { RelayHibernation } from "./session.ts";

// RelayConfig bounds all resources held by a Relay, as Go's RelayConfig.
// An absent or zero limit takes the default its comment states; any other
// must be a positive integer. The counts are over the sessions this Relay
// holds.
export interface RelayConfig {
  rememberTransit?: (nonce: string) => Promise<boolean>;
  terminal?: import("./transit-policy.ts").TerminalPins;
  // domain is the signature namespace admitted by the relay.
  domain?: string;
  // keypair is the relay's static key, which devices learn in the
  // handshake. Required.
  keypair: Keypair;
  // networks, if any, are the only Networks admitted (32-byte ids); none
  // admits any.
  networks?: Uint8Array[];
  // pendingHandshakes bounds the handshakes in progress. Default 64.
  pendingHandshakes?: number;
  // sessions bounds the sessions of members and Nodes, all Networks
  // together. Default 1024.
  sessions?: number;
  // sessionsPerNetwork bounds those of one Network. Default 64.
  sessionsPerNetwork?: number;
  // guestSessions bounds the guests' sessions. Default 256.
  guestSessions?: number;
  // guestSessionsPerNetwork bounds those to one Network the Relay serves,
  // whoever the guests are. Default 16.
  guestSessionsPerNetwork?: number;
  // guestSessionsPerGrantee bounds those to one Network from one guest
  // Network, or from anonymous guests, all of them together: an anonymous
  // guest is only a key, which anyone may draw. Default 8.
  guestSessionsPerGrantee?: number;
  // pairSessions bounds the sessions of devices let in only to pair with a
  // Node, all Nodes together. Default 32.
  pairSessions?: number;
  // pairSessionsPerNode bounds those pairing with one Node. Default 2.
  pairSessionsPerNode?: number;
  // pairsPerNodeMinute bounds how many devices pair with one Node a
  // minute. Default 6.
  pairsPerNodeMinute?: number;
  // pairLifetimeMs ends a pairing session this long after it began.
  // Default 3 min.
  pairLifetimeMs?: number;
  // forwardsPerSession bounds the connections one session has forwarded
  // at once; a pairing session has one. Default 8.
  forwardsPerSession?: number;
  // forwardsPerNode bounds the connections forwarded to one Node at once.
  // Default 64.
  forwardsPerNode?: number;
  // handshakeTimeoutMs bounds each handshake. Default 10 s.
  handshakeTimeoutMs?: number;
  // maxLifetimeMs ends every session this long after it began. Default
  // 24 h.
  maxLifetimeMs?: number;
  // keptIdleTimeoutMs ends a session that is forwarding a connection only
  // once its device has sent nothing for this long; one forwarding none
  // ends after 45 s. A forward's two legs end together, when either
  // device's session ends or either end resets its leg. Default 60 min,
  // at least 45 s, as Go's RelayConfig.KeptIdleTimeout.
  keptIdleTimeoutMs?: number;
  // services serve the services a Node opens to a relay (today
  // DISCOVERY_SERVICE alone) on the sessions of owners registering their
  // Node, keyed by service; keywire/relay-server/discovery implements
  // DISCOVERY_SERVICE. A service not in it is refused as unserved, and a
  // Relay with none keeps nothing for them. The Relay keeps its own copy.
  services?: ReadonlyMap<number, RelayService>;
  // clientAddr, if given, resolves the client address of each dial the
  // host hands admit with its request, before its handshake: a session's
  // RelaySession.from; undefined for none. It may not block. Without it no
  // address is resolved: a relay behind a proxy must say which header to
  // trust, and a relay facing its clients may return the peer's address.
  clientAddr?: (req: RelayRequest) => string | undefined;
  // log hears events with the first four bytes of the Network, in hex;
  // nothing is logged without it.
  log?: (event: string, network: string) => void;
  // hibernation, if given, lets its host drop the Relay while its sessions
  // are idle. The Relay then pings no one and sets no timer that outlives
  // a handshake or a forward: the host calls sweep() every minute or so.
  hibernation?: RelayHibernation;
}

export type Limits = Required<
  Omit<
    RelayConfig,
    | "rememberTransit"
    | "terminal"
    | "domain"
    | "keypair"
    | "networks"
    | "log"
    | "hibernation"
    | "services"
    | "clientAddr"
  >
>;

// RELAY_IDLE_TIMEOUT_MS ends a relay session that sent nothing for this
// long, unless it forwards a connection (keptIdleTimeoutMs).
export const RELAY_IDLE_TIMEOUT_MS = 45_000;

const defaults: Limits = {
  pendingHandshakes: 64,
  sessions: 1024,
  sessionsPerNetwork: 64,
  guestSessions: 256,
  guestSessionsPerNetwork: 16,
  guestSessionsPerGrantee: 8,
  pairSessions: 32,
  pairSessionsPerNode: 2,
  pairsPerNodeMinute: 6,
  pairLifetimeMs: 3 * 60_000,
  forwardsPerSession: 8,
  forwardsPerNode: 64,
  handshakeTimeoutMs: 10_000,
  maxLifetimeMs: 24 * 60 * 60_000,
  keptIdleTimeoutMs: 60 * 60_000,
};

export function relayLimits(cfg: RelayConfig): Limits {
  if (cfg.keypair.publicKey.length !== 32) throw new Error("keywire: invalid relay keypair");
  if (cfg.networks?.some((n) => n.length !== 32))
    throw new Error("keywire: network id must be 32 bytes");
  // The map's size is checked before any of it is read.
  if ((cfg.services?.size ?? 0) > RELAY_SERVICES.length)
    throw new Error("keywire: more relay services than a Node opens to a relay");
  for (const [service, svc] of cfg.services ?? []) {
    if (!RELAY_SERVICES.includes(service))
      throw new Error(`keywire: service ${service} is not one a Node opens to a relay`);
    if (
      typeof svc?.registered !== "function" ||
      typeof svc.ended !== "function" ||
      typeof svc.serve !== "function"
    )
      throw new Error(`keywire: relay service ${service} is not a RelayService`);
  }
  if (cfg.clientAddr !== undefined && typeof cfg.clientAddr !== "function")
    throw new Error("keywire: clientAddr must be a function");
  const limits = { ...defaults };
  // An absent or zero limit takes its default; any other must be a positive
  // integer.
  for (const key of Object.keys(defaults) as (keyof Limits)[]) {
    const value = cfg[key] ?? 0;
    if (!Number.isSafeInteger(value) || value < 0)
      throw new Error("keywire: relay limits must be integers of 0 or more");
    limits[key] = value === 0 ? defaults[key] : value;
  }
  if (limits.keptIdleTimeoutMs < RELAY_IDLE_TIMEOUT_MS)
    throw new Error("keywire: relay keptIdleTimeoutMs must be at least 45 s");
  return limits;
}
