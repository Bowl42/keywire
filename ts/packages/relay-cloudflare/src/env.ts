import type { DiscoveryDirectoryObject } from "./directory-object.ts";
import type { RelayNetwork } from "./relay-network.ts";

export interface Env {
  TRANSIT_WITHDRAW?: string;
  TRANSIT_BINDING?: string;
  TRANSIT_MANIFEST?: string;
  RELAY_NETWORK: DurableObjectNamespace<RelayNetwork>;
  // DISCOVERY_DIRECTORY holds the listings of every Network's Nodes, for a
  // relay serving discovery; it is never reached without it.
  DISCOVERY_DIRECTORY: DurableObjectNamespace<DiscoveryDirectoryObject>;
  // DOMAIN, if set, is the signature domain of the Networks served
  // (spec/identity.md); "keywire" when unset.
  DOMAIN?: string;
  // NETWORKS, if set, are the only Networks served: hex ids, comma separated.
  NETWORKS?: string;
  // DISCOVERY, "on", serves discovery (spec/discovery.md): Nodes' listings
  // and the /nearby and /reach lookups. Off when unset.
  DISCOVERY?: string;
  // DISCOVERY_PAGE is the optional http(s) pairing page.
  DISCOVERY_PAGE?: string;
  // DISCOVERY_ORIGINS, with it, are the origins of the application's pages
  // whose scripts may read the lookups: comma separated.
  DISCOVERY_ORIGINS?: string;
  // DISCOVERY_SAME_NETWORK, with it, is the rule for nearby: address (the
  // default), address-or-ipv6-64 or private.
  DISCOVERY_SAME_NETWORK?: string;
}
