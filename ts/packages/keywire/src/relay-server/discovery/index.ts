// keywire/relay-server/discovery: the relay side of keywire's optional
// discovery module (spec/discovery.md), as Go's package discovery serves
// it: the listings Nodes give on service 6, and the /nearby and /reach
// lookups of the application's pages. A relay serves it by giving a
// DiscoveryService to its Relay as RelayConfig.services's
// DISCOVERY_SERVICE, with its clientAddr as RelayConfig.clientAddr, and
// handing its fetch those requests. A relay that imports none of it
// carries none of it.
export {
  type Addr,
  canonicalAddr,
  SAME_NETWORK_RULES,
  type SameNetwork,
  sameNetwork,
} from "./addr.ts";
export {
  type DiscoveryDirectory,
  type DiscoveryEntry,
  type DiscoveryNode,
  type DiscoveryPut,
  MAX_NEARBY,
  type MemoryDirectoryOptions,
  MemoryDiscoveryDirectory,
} from "./directory.ts";
export { MAX_REACH_BODY } from "./http.ts";
export {
  DiscoveryStatus,
  MAX_INFO,
  MAX_LISTING,
  MAX_NAME_RECORDS,
  MAX_REACH_TTL_MS,
  MAX_RESULT,
} from "./listing.ts";
export {
  type DiscoveryLimits,
  type DiscoveryOptions,
  defaultDiscoveryLimits,
  MAX_ORIGINS,
  MAX_TRUSTED_PROXIES,
} from "./options.ts";
export { DiscoveryService } from "./service.ts";
