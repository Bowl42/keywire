import { resolveDomain } from "../../domain.ts";
import { validOrigin, validPage } from "../../urls.ts";
import { type Prefix, parsePrefix, SAME_NETWORK_RULES, type SameNetwork } from "./addr.ts";
import type { DiscoveryDirectory } from "./directory.ts";

// MAX_ORIGINS bounds DiscoveryOptions.origins, MAX_TRUSTED_PROXIES its
// trustedProxies.
export const MAX_ORIGINS = 16;
export const MAX_TRUSTED_PROXIES = 64;

// DiscoveryLimits bound what a relay's discovery serves: the operator's
// policy, as Go's discovery.Limits, unlike the bounds of the wire, which
// client and relay share. An absent or zero field takes its default; one
// out of its range is refused.
export interface DiscoveryLimits {
  // requests bounds the HTTP requests served at once, 1 to 4096; past it,
  // 503. Default 64.
  requests?: number;
  // reachPerMinute and nearbyPerMinute bound one address's /reach and
  // /nearby requests in a window of a minute, 1 to 1000; past them, 429.
  // Defaults 10 and 30.
  reachPerMinute?: number;
  nearbyPerMinute?: number;
  // addresses bounds the addresses a window counts, 1 to 2^20; past it, a
  // new address gets 429. Default 4096.
  addresses?: number;
  // listingsPerMinute bounds the listings one session gives a minute, 1 to
  // 600; past it, BUSY. Default 6.
  listingsPerMinute?: number;
  // listedSessions and lookupCalls bound the directory work in flight, in
  // two pools apart, so that neither starves the other. A session holds a
  // unit of listedSessions from its first put until the drop at its end
  // settles, 1 to 2^20, default 1024 (a Relay's sessions); a lookup holds
  // one of lookupCalls until its call settles, left to settle or not, 1 to
  // 4096, default 64. With none free a listing is BUSY, a lookup 503,
  // without a call.
  listedSessions?: number;
  lookupCalls?: number;
  // bodyTimeoutMs bounds reading a /reach body, writeTimeoutMs the host
  // taking an answer (a lookup's directory call included), and
  // listingTimeoutMs a listing exchange (its directory call included):
  // 10 ms to 1 min each, in whole ms. Defaults 5 s.
  bodyTimeoutMs?: number;
  writeTimeoutMs?: number;
  listingTimeoutMs?: number;
}

export type Limits = Required<DiscoveryLimits>;

const defaults: Limits = {
  requests: 64,
  reachPerMinute: 10,
  nearbyPerMinute: 30,
  addresses: 4096,
  listingsPerMinute: 6,
  listedSessions: 1024,
  lookupCalls: 64,
  bodyTimeoutMs: 5_000,
  writeTimeoutMs: 5_000,
  listingTimeoutMs: 5_000,
};

const ranges: Record<keyof Limits, [number, number]> = {
  requests: [1, 4096],
  reachPerMinute: [1, 1000],
  nearbyPerMinute: [1, 1000],
  addresses: [1, 1 << 20],
  listingsPerMinute: [1, 600],
  listedSessions: [1, 1 << 20],
  lookupCalls: [1, 4096],
  bodyTimeoutMs: [10, 60_000],
  writeTimeoutMs: [10, 60_000],
  listingTimeoutMs: [10, 60_000],
};

// defaultDiscoveryLimits are the limits an absent field takes.
export function defaultDiscoveryLimits(): Limits {
  return { ...defaults };
}

// DiscoveryOptions configure a relay's discovery; the DiscoveryService
// constructor checks every field.
export interface DiscoveryOptions {
  domain?: string;
  // page is the optional http(s) pairing URL, at most 128 bytes in the
  // shared URL grammar. Its origin is allowed alongside origins.
  page?: string;
  // origins are the origins of the application's pages, at most 16, each
  // an http or https scheme://host[:port] of at most 200 bytes, given
  // once. An answer to a request whose Origin is one of them, byte for
  // byte, lets that page's scripts read it; others get no CORS header.
  origins?: readonly string[];
  // clientIPHeader names the header a trusted proxy gives the client's
  // address in; with trustedProxies, at most 64, the addresses or
  // prefixes (address/bits) of those proxies. Both or neither.
  clientIPHeader?: string;
  trustedProxies?: readonly string[];
  // sameNetwork is the rule for listing nearby; "address" by default.
  sameNetwork?: SameNetwork;
  // limits are the operator's bounds.
  limits?: DiscoveryLimits;
  // directory holds the listings; a MemoryDiscoveryDirectory of its own
  // by default.
  directory?: DiscoveryDirectory;
  // now is the clock, in ms; Date.now by default.
  now?: () => number;
}

export interface Settings {
  domain: string;
  page: string;
  origins: string[];
  clientIPHeader: string;
  trustedProxies: Prefix[];
  sameNetwork: SameNetwork;
  limits: Limits;
}

// settings checks opts, or throws.
export function settings(opts: DiscoveryOptions): Settings {
  // Each list's length is checked before any of it is read.
  const given = opts.origins ?? [];
  if (!Array.isArray(given) || given.length > MAX_ORIGINS)
    throw new Error(`discovery: at most ${MAX_ORIGINS} origins`);
  const origins = [...given];
  origins.forEach((o, i) => {
    if (typeof o !== "string" || !validOrigin(o) || origins.indexOf(o) !== i)
      throw new Error(
        `discovery: origin ${i} is not an http or https scheme://host[:port] of at most 200 bytes, given once`,
      );
  });
  const page = opts.page ?? "";
  if (typeof page !== "string" || (page !== "" && !validPage(page)))
    throw new Error("discovery: page must be an http or https URL of at most 128 bytes");
  if (page !== "") {
    const slash = page.indexOf("/", page.indexOf("://") + 3);
    const origin = slash < 0 ? page : page.slice(0, slash);
    if (!origins.includes(origin)) origins.push(origin);
  }
  const header = opts.clientIPHeader ?? "";
  const listed = opts.trustedProxies ?? [];
  if (!Array.isArray(listed) || listed.length > MAX_TRUSTED_PROXIES)
    throw new Error(`discovery: at most ${MAX_TRUSTED_PROXIES} trusted proxies`);
  const proxies = [...listed];
  if ((header === "") !== (proxies.length === 0))
    throw new Error("discovery: a client address header and trusted proxies go together");
  if (header !== "" && !token(header))
    throw new Error("discovery: invalid client address header name");
  const trustedProxies = proxies.map((p, i) => {
    const prefix = typeof p === "string" ? parsePrefix(p) : undefined;
    if (!prefix) throw new Error(`discovery: trusted proxy ${i} is not an address or prefix`);
    return prefix;
  });
  const sameNetwork = opts.sameNetwork ?? "address";
  if (!SAME_NETWORK_RULES.includes(sameNetwork))
    throw new Error("discovery: unknown same-network rule");
  const limits = { ...defaults };
  for (const key of Object.keys(defaults) as (keyof Limits)[]) {
    const v = opts.limits?.[key] ?? 0;
    const [min, max] = ranges[key];
    const value = v === 0 ? defaults[key] : v;
    if (!Number.isSafeInteger(value) || value < min || value > max)
      throw new Error(`discovery: limits.${key} is ${min} to ${max}`);
    limits[key] = value;
  }
  return {
    domain: resolveDomain(opts.domain),
    page,
    origins,
    clientIPHeader: header,
    trustedProxies,
    sameNetwork,
    limits,
  };
}

// token reports whether s is an HTTP header name.
function token(s: string): boolean {
  return /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(s);
}
