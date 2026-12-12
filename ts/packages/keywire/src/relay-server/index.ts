// keywire/relay-server: a relay to run, as a server or a Worker. Devices
// need none of it: they reach relays through the main entry.

// SUBPROTOCOL is the WebSocket subprotocol keywire runs on.
// A host closes a WebSocket on which chooseSubprotocol chose another
// keywire version with CLOSE_INCOMPATIBLE and INCOMPATIBLE_REASON.
export { CLOSE_INCOMPATIBLE, chooseSubprotocol, INCOMPATIBLE_REASON, SUBPROTOCOL } from "../ws.ts";
export type { RelayConfig } from "./config.ts";
export { Relay, type RelayAdmission } from "./relay.ts";
export {
  DISCOVERY_SERVICE,
  RELAY_SERVICES,
  type RelayRequest,
  type RelayService,
  type RelaySession,
} from "./service.ts";
export type { RelayPath, SavedRegistration, SavedRelaySession } from "./session.ts";
export { type TerminalPins, TRANSIT, terminalPins } from "./transit-policy.ts";
export { relayUrlNetwork } from "./url.ts";
