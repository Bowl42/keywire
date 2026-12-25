import { resolveDomain } from "@openvandra/keywire";
import {
  DiscoveryService,
  MAX_ORIGINS,
  type SameNetwork,
} from "@openvandra/keywire/relay-server/discovery";
import type { Env } from "./env.ts";

export interface RelaySettings {
  // domain is the signature domain of the Networks served.
  domain: string;
  // networks are the only Networks served, lowercase hex; none for all.
  networks: string[];
  // discovery, if set, is how the relay serves discovery; none serves none.
  discovery?: DiscoverySettings;
}

export interface DiscoverySettings {
  page: string;
  // origins are the application's pages that may read the lookups.
  origins: string[];
  sameNetwork: SameNetwork;
}

// settings reads the Worker's variables, or throws for any it cannot take:
// a DOMAIN keywire refuses; NETWORKS that are not distinct lowercase hex Network ids separated by
// commas; DISCOVERY other than "" or "on"; DISCOVERY_ORIGINS or
// DISCOVERY_SAME_NETWORK or DISCOVERY_PAGE without it, or that discovery refuses.
export function settings(env: Env): RelaySettings {
  const domain = resolveDomain(env.DOMAIN || undefined);
  const raw = env.NETWORKS ?? "";
  const networks = raw === "" ? [] : raw.split(",");
  if (networks.some((n) => !/^[0-9a-f]{64}$/.test(n)) || new Set(networks).size !== networks.length)
    throw new Error("NETWORKS must be distinct lowercase hex Network ids separated by commas");
  const on = env.DISCOVERY ?? "";
  const origins = env.DISCOVERY_ORIGINS ?? "";
  const page = env.DISCOVERY_PAGE ?? "";
  const same = env.DISCOVERY_SAME_NETWORK ?? "";
  if (on !== "" && on !== "on") throw new Error('DISCOVERY must be "" or "on"');
  if (on === "") {
    if (page !== "" || origins !== "" || same !== "")
      throw new Error(
        "DISCOVERY_PAGE, DISCOVERY_ORIGINS and DISCOVERY_SAME_NETWORK need DISCOVERY=on",
      );
    return { domain, networks };
  }
  const discovery = {
    page,
    // One past the most discovery takes, so that it refuses more, unread.
    origins: origins === "" ? [] : origins.split(",", MAX_ORIGINS + 1),
    sameNetwork: (same === "" ? "address" : same) as SameNetwork,
  };
  try {
    new DiscoveryService({ ...discovery, domain });
  } catch (error) {
    throw new Error(
      `DISCOVERY_PAGE, DISCOVERY_ORIGINS or DISCOVERY_SAME_NETWORK: ${(error as Error).message}`,
    );
  }
  return { domain, networks, discovery };
}
