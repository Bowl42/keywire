# Discovery at a relay (optional)

<!-- Source: go/discovery/ (client.go: the Go client), go/relay_service.go, go/relay_watch.go, go/cmd/keywire-relay/main.go, proto/keywire/discovery/v1/discovery.proto, ts/packages/keywire/src/discovery/ (the browser's side), ts/packages/keywire/src/relay-server/discovery/ (the TypeScript relay's), ts/packages/keywire/src/relay-server/service.ts, ts/packages/relay-cloudflare/src/directory-object.ts -->

A relay may help a person find a Node from a web page: by **reach code**,
a short code the Node shows and the person types elsewhere, or by
**nearby** listing, the Nodes registered from the same network as the
browser asking. It only helps find. What a browser learns is a NetworkID,
a NodeID and a key; the pairing that follows (a knock, handshake.md)
proves the key end to end, and the person at the Node still lets the
device in. A reach code discovers; it is no credential and admits nothing.
A relay says only what it was told, and is trusted for what it lists no
more than for what it forwards.

Discovery is a module, **off by default**. A relay or Node that does not
enable it builds none of it and runs no watcher, timer or goroutine for it
(`scripts/check-optional.sh` checks that the chat example links no
discovery symbol, and that `keywire-relay`, which imports it, does; that
the TypeScript main entry and `@openvandra/keywire/relay-server` bundle none of it, and
`@openvandra/keywire/discovery` and `@openvandra/keywire/relay-server/discovery` do; tests check
that a Relay without it refuses service 6 and keeps no discovery state, in
Go and TypeScript, and a Network starts nothing for it until a watch is
opened). The core keeps only the seams named below. The page a person
uses is the application's: keywire serves no page, content or brand.

## Listing (Node to relay, service 6)

A registered owner session (relay.md) may open service **6** on its relay
session. On it the Node writes one framed message (the 4-byte big-endian
length then the bytes, as on other framed services) holding a
`DiscoveryListing` (`proto/keywire/discovery/v1/discovery.proto`, a
package of its own so that a program without discovery links none of it),
then closes its write side. The relay:

- reads the length first and refuses one over **6284** before
  allocating: `4 * (MaxEnvelopeSize + 3) + 128`, four name records of
  1536 bytes with their tag and 2-byte length, and 128 bytes for the other
  fields at their bounds (`info` 66, `reach` 10, `reach_ttl_ms` 4,
  `nearby` 2) with room to spare; the complete message and end of stream must arrive within
  **5 s** (`Limits.ListingTimeout`) of the service byte, and nothing may
  follow the message;
- decodes strictly (README.md: unknown fields, repeated singular fields
  and wrong wire types refused), with `name_records` counted before
  decoding them;
- takes at most **1** listing stream per session at a time and at most
  **6** listings per session per minute (`Limits.ListingsPerMinute`),
  both checked before any record is verified; a stream stops counting
  before its answer is sent, so a Node that lists again on reading it is
  not answered `BUSY`;
- answers every listing stream it serves with one framed
  `DiscoveryResult` (field 1, `status`; field 2, optional `page`), then closes. Reset code 1 is kept
  for a relay that does not serve service 6 at all.

| `status` | Value | When | Node's next step |
|---|---|---|---|
| `OK` | 1 | accepted (or withdrawn) | none |
| `COLLISION` | 2 | `reach` is another session's live code; nothing changed | draw a new code and send again |
| `BUSY` | 3 | another listing stream open, or over 6 per minute; checked before the message is read | retry later, latest listing only |
| `INVALID` | 4 | oversized, late, malformed (the stream ending before the message does included), a field past its rule, or name records that do not verify | stop sending to this session until the listing changes |

A Node decodes the result strictly: exactly one framed message of at most
**144** bytes, `status` one of the four values and `page` empty or an
http(s) URL in the shared URL grammar of at most **128** bytes, then end of stream; any
other answer, a reset with code 0, or no answer within **5 s**
(`PublisherOptions.Timeout`) counts as `BUSY` (transient). Only `COLLISION` makes it draw a new code.

| Field | Number | Rule |
|---|---|---|
| `nearby` | 1 | the Node may be listed to browsers on its network |
| `reach` | 2 | empty, or a reach code (below) |
| `reach_ttl_ms` | 3 | with `reach`: 1 to 600000 (10 min); else 0 |
| `info` | 4 | at most **64** bytes, the application's (what its page shows); keywire bounds it and passes it on |
| `name_records` | 5 | at most **4** roster records proving the Network's name (roster.md), or none |

The relay answers `INVALID` if any rule fails or `name_records` together
with the session's credentials are not accepted by an empty roster of the
session's Network, and `COLLISION` if its `reach` is the live code of
another session. Replacement is atomic: a listing not answered `OK` leaves the previous one in force,
an accepted one replaces it whole, and an empty `DiscoveryListing` (all
fields default) withdraws it. A listing belongs to its session: it ends
with that session, and a replaced session's end does not touch the
replacing session's listing. The Node's name is its owner record's, which
the relay already holds. A relay without discovery resets service 6 with
code 1.

## Reach codes

8 characters from the 30-character alphabet

```
23456789ABCDEFGHJKMNPQRSTVWXYZ
```

drawn uniformly by rejection sampling (Go `discovery.NewReachCode`). A
typed code is normalised by upper-casing ASCII letters (no other
character is case-mapped, so that every runtime agrees) and removing
spaces and `-`, stopping at the first character that cannot be part of
a code, or at a ninth, so that a long input costs nothing;
anything that is then not 8 characters of the alphabet is no code (Go
`discovery.NormalizeReach`, TS `normalizeReach`). A relay keeps a code
until `reach_ttl_ms` passes, the listing is replaced or withdrawn, or the
session ends.

## Client address

The relay resolves one client address per request, the same way for a
Node's WebSocket registration and for HTTP lookups:

- **Direct** (default): the TCP peer's address.
- **Behind proxies**: the relay is given a header name and the set of
  trusted proxy addresses or prefixes (`Options.TrustedProxies`, at most
  **64**). The header is read only when the TCP peer is in that set; it
  must occur exactly once and hold exactly one address (no list, no
  comma, no port). A request from a trusted proxy whose header is missing,
  repeated or invalid is refused (HTTP 400; a registration then gets no
  address and is never listed nearby); it never falls back to the proxy's
  own address. A request from an untrusted peer uses its TCP address and
  ignores the header.

IPv4-mapped IPv6 is unmapped and zones are dropped. Addresses are read
in the grammar of Go's `netip.ParseAddr` (dotted IPv4 without leading
zeros; IPv6 with at most one `::` standing for at least one group, an
optional trailing dotted IPv4 and an optional zone), and a prefix as
`netip.ParsePrefix` reads it; an IPv4-mapped prefix is the IPv4 prefix it
maps. The TypeScript relay writes each address in one canonical text
(dotted IPv4, RFC 5952 IPv6), so that equal addresses are equal strings;
its host hands it the peer's address without a port (Node's
`socket.remoteAddress`; on Cloudflare, `CF-Connecting-IP`, which
Cloudflare sets on every request), and joins a repeated header's values
with `, `, as fetch's `Headers` do, so that a repeated header from a
trusted proxy is refused as a list is.

## Same network

By default two addresses are on the **same network** only when they are
equal after the normalisation above: a browser and a Node behind one NAT.
Policies a deployment may choose instead (`Options.SameNetwork`):

- `SameAddress` (default);
- `SameAddressOrIPv6Prefix64`: also both IPv6 in one /64;
- `PrivateNetworks`: also both private, loopback or link-local. This
  groups unrelated private networks (two LANs behind one relay host, every
  client of a VPN); it is for a relay serving one site only.

An address that is not known never matches anything.

## HTTP endpoints

| Request | Answer |
|---|---|
| `GET /nearby` | 200, JSON array of at most **16** Nodes whose listing has `nearby`, registered from the client's network, most recently registered first |
| `POST /reach` | body `{"code": "<typed>"}`; 200 with one Node, 404 `not found`, 400 `bad request` |
| `OPTIONS /nearby`, `OPTIONS /reach` | 204, `Access-Control-Allow-Methods: GET` or `POST`, `Access-Control-Allow-Headers: Content-Type` |

A Node is

```json
{"network": "<hex>", "node": "<hex>", "key": "<hex>", "name": "...", "networkName": "...", "info": "<base64url>"}
```

ids and key in lowercase hex, `networkName` `""` without `name_records`,
`info` unpadded base64url, `""` for none. Answers carry `Content-Type:
application/json` and `Cache-Control: no-store`. JSON is written without
HTML escaping, so that a name of 64 bytes takes at most 128 (a `"` or `\`
escaped to two bytes); a Node is then at most 572 bytes and an answer at
most **9169** (`2 + 16 × 573 − 1`), the bound the TypeScript client
derives and reads to (vector `testdata/vectors/discovery/answers.json`,
the largest answer).

A `/reach` body has one form only: a JSON object with the single key
`code`, a string without escapes or control characters, JSON white space
alone around tokens, valid UTF-8 without a byte order mark, at most
**256** bytes; anything else is 400 (vectors
`testdata/vectors/discovery/reach-bodies.json`). The code rides in the
body rather than the URL, so that ordinary request logs do not record it.
A typed string that normalises to no code is answered 404, as an unknown
code; the TypeScript client does not send one.

**Operator limits.** The counts and timeouts below marked with a field
are the relay operator's policy, `Options.Limits` of package discovery, a
zero field taking the default given here: `Requests` (1 to 4096),
`ReachPerMinute` and `NearbyPerMinute` (1 to 1000), `Addresses` (1 to
2^20), `ListingsPerMinute` (1 to 600), and `BodyTimeout`, `WriteTimeout`
and `ListingTimeout` (10 ms to 1 min); the TypeScript relay, whose
directory may be remote, adds `listedSessions` (1 to 2^20, default
1024) and `lookupCalls` (1 to 4096, default 64), below. The bounds of the wire (the
listing's and result's sizes, `MaxInfo`, `MaxNameRecords`,
`MaxReachTTL`, 16 Nodes and the answer's 9169 bytes) are fixed: clients
and relays share them.

**Order of checks.** For each request the relay resolves the client
address, then takes a concurrency slot (at most **64** discovery requests
at a time, `Requests`, else 503 `busy`), then counts the request against
the rate limit (below), and only then reads the body, with a **5 s**
deadline for the whole body (`BodyTimeout`), and looks anything up; a code's expiry is judged at the
lookup, after the body, under the listing lock. Every answer, an error
too, is written within a **5 s** write deadline (`WriteTimeout`; after
the body's, for `/reach`), so that a client that stops reading cannot hold a slot. (The TypeScript
relay hands its host a `Response` whose body frees the slot once the host
has taken all of it, and is cut, freeing it, at that deadline; an
`OPTIONS` answer, with no body, frees it at once.) A request without a client address
is refused before the rate limit, so it cannot pass uncounted. An
`OPTIONS` preflight takes an address and a slot but counts against
neither limit: it looks nothing up. Any other method is 405.

**Rate limit.** Fixed one-minute windows: at the start of each window the
address table is emptied. Within a window each address may make at most
**10** reach tries (`ReachPerMinute`) and **30** nearby requests
(`NearbyPerMinute`), and the table holds at most **4096** addresses
(`Addresses`); a request over either is answered 429 `busy`.

**Origins.** The relay is given the origins of the application's pages
(`Options.Origins`, at most **16**, each at most **200** bytes, `http` or
`https` `scheme://host[:port]` in the URL grammar of README.md, with no
path, user info, query or fragment; `*`, `null` and anything malformed are
refused when the relay starts). When a request's `Origin` equals one of
them byte for byte, the answer carries `Access-Control-Allow-Origin:
<origin>` and `Vary: Origin`; other origins get no CORS header. CORS only
stops other pages' scripts from reading answers in a browser; it does not
authenticate, and anyone may query the endpoints directly. What bounds
enumeration is the rate limit and the reach code's space (30^8).

## Seams in the core

- **Relay.** `RelayConfig.Services`, a map from the services a Node
  opens to a relay (the core assigns them; today `DiscoveryService`, 6,
  alone, and any other key fails `NewRelay`) to a `RelayService`:
  `Registered(s)` and `Ended(s)`, which may not block, are told of each
  owner session registering its Node, and of its end, once; `Serve(s,
  st)` is handed each stream of its service such a session opens, only
  once every service has been told of the session, on a goroutine of its
  own, and must return once `st` is reset, since
  `Relay.Close` waits for it. `s` is a `*RelaySession` (Network, Node,
  key, name, resolved address, registration time and, by
  `Credentials()`, a copy of the records it proved itself with), unique
  per session and the same for every service, so a service keys what it
  holds by it. A service not in the map, and every service on member and
  guest sessions, is refused as unserved. `RelayConfig.ClientAddr(req)`,
  if set, resolves the address of each WebSocket before its handshake,
  the session's `From`; nil resolves none (a relay behind a proxy must
  name what to trust). The discovery `Relay` is the `RelayService` of
  service 6, its `ClientAddr` method the resolver, and its `Handler()`
  serves the endpoints above: the application mounts it before the relay
  on its own mux, where it matches `/nearby` and `/reach` as the request
  reaches it (under a prefix, through `http.StripPrefix`).
- **TypeScript relay.** The same seam in `@openvandra/keywire/relay-server`
  (relay.md): `RelayConfig.services`, a `ReadonlyMap` from service to
  `RelayService` (`registered(s)`, `ended(s)`, `serve(s, st)`), and
  `RelayConfig.clientAddr(req)`, resolving a `RelayRequest` the host gives
  `Relay.admit(urlPath, req)`; `DISCOVERY_SERVICE` is 6. `s` is a
  `RelaySession` whose `id` keys what a service holds, kept with the
  session under hibernation: a restored session is told as `registered`
  again with the same `id`, and a saved one the Relay cannot go on with
  as `ended`. The discovery `DiscoveryService` is the service of 6, its
  `clientAddr` the resolver, and its `fetch(req, remoteAddress)` serves
  the endpoints above as the request's path reaches it (a host serving
  them under a prefix strips it).
- **Node.** `Network.WatchRelays(ctx)` returns a `RelayWatch`, at most
  **16** open on a Network at once (else `ErrBusy`): `Registrations()`
  returns the registrations up now, each a `RelayRegistration` naming one
  session (a registration made again after a drop is another), and
  `Changed()` is signalled (capacity 1, coalescing) after any change, the
  registrations and the signal kept under one lock so that what
  `Registrations` returns after a signal holds that change or a later
  one; it closes when `ctx` ends or the Network closes.
  `Network.OpenRelayService(ctx, reg, service)` opens a service on one
  registration still up, for services the core lists as Node-to-relay
  only (today `DiscoveryService`, 6); any other byte is an error, and a
  registration gone is `ErrClosed`.
- **Publishing.** `discovery.NewPublisher(network, opts)` starts a
  `Publisher`; `Publish(Listing)` hands it the listing (`Nearby`,
  `ReachTTL`, `Info`, `NameRecords`, which `Roster.NameProof(key, 4)`
  gives) and returns the reach code drawn for it if `ReachTTL` is set.
  `Refresh(Listing)`, with a zero `ReachTTL`, replaces the listing but
  keeps a live reach code until it ends, so that a change to `Info` or
  the name does not change the code a person was shown. The
  Publisher owns it from then on: it sends it to every registered session
  and again to each new one, coalesces changes (the latest wins), bounds
  each send by **5 s** (`PublisherOptions.Timeout`, 10 ms to 1 min), sends a code with the time it has left, and acts
  on each result as the table above says: on `COLLISION` it draws a new
  code, told to `OnCode`, at most **3** times per listing, then reports
  `ErrCollision` to `OnError` and sends that listing no more; on `BUSY` it
  retries after a backoff from **10 s** (`Backoff`, 10 ms to 1 h) doubling
  to **5 min** (`MaxBackoff`, `Backoff` to 1 h) (jittered),
  sending only the latest listing when it does; on `INVALID` it reports
  `ErrInvalid` and stops for that session until the next `Publish` or
  `Refresh`; on a
  reset with code 1 it stops for that session for good. An empty
  `Listing` withdraws it. It stops everything, without blocking, when it
  is closed or the Network closes.

## Implementations

- Go: package `go/discovery` (relay and Node sides); `keywire-relay`
  enables it with `-discovery`, `-origin` (repeatable), `-client-ip-header`
  with `-trusted-proxy` (repeatable), and `-same-network`.
- Go client: `discovery.Client{HTTP *http.Client}` with
  `Nearby(ctx, relay) ([]Node, error)` and
  `Reach(ctx, relay, typed) (Node, bool, error)`, for Go devices and tools
  asking a relay as a browser does, with the same checks as the
  TypeScript client below. `HTTP` nil is a client whose requests take at
  most 10 s; redirects are refused. `Reach` reads `typed` with
  `NormalizeReach` and sends nothing for what is not then a code (not
  found, as for 404). 429 and 503 are `keywire.ErrBusy`; an answer past
  9169 bytes, not valid UTF-8, or of any other shape is `ErrAnswer`; a
  404 from `/nearby` is an error.
- TypeScript relay: subpath `@openvandra/keywire/relay-server/discovery`, the
  relay side as package `go/discovery` serves it, on the wire alike (the
  same listing and result bytes, statuses, bounds, checks and their order,
  JSON answers byte for byte). `new DiscoveryService(opts)` checks every
  field of `DiscoveryOptions` (`origins`, `clientIPHeader` with
  `trustedProxies`, strings of an address or `address/bits`,
  `sameNetwork`, one of `"address"` (default), `"address-or-ipv6-64"` and
  `"private"`, `limits`, a `DiscoveryLimits` whose fields are Go's
  `Limits` in whole ms (`bodyTimeoutMs`, `writeTimeoutMs`,
  `listingTimeoutMs`), with the same defaults and ranges, `directory` and
  `now`) and throws for one out of its rule. It is the `RelayService` of
  service 6 (relay.md), its `clientAddr(req)` the resolver, and
  `fetch(req, remoteAddress)` answers `/nearby` and `/reach` (any other
  path 404) for a host that hands it a fetch `Request` and the peer's
  address. Its listings are held by a `DiscoveryDirectory`: `put(session,
  entry, now)` (`"ok"`, `"collision"`, or `"full"`, which the Node is
  answered `BUSY`), `drop(session)`, `nearby(from, rule)` and `reach(code,
  now)`, each a promise, keyed by `RelaySession.id`; the service makes each
  session's calls in the order its events came, and a directory applies
  them in the order made. `MemoryDiscoveryDirectory` holds them in memory,
  at most `maxEntries` (1 to 2^20, default 65536). A host that keeps its
  sessions in instances of their own implements the interface where all of
  them reach it; a directory call that fails is answered `BUSY` to a Node
  and 503 `busy` to a lookup. The rate limits and the requests in flight
  are the service's own. Directory calls are bounded in time and number:
  - a listing's `put` must settle within the listing exchange's
    `ListingTimeout` (counted from the service byte, as the read is), a
    lookup's `nearby` or `reach` within its answer's write deadline; one
    that does not is answered `BUSY` or 503 `busy`, freeing the stream or
    the slot (that 503, as one refused before a slot, holds none while it
    is written), and is left to settle;
  - two pools of units, apart, bound all directory work, so that neither
    starves the other: a session holds a unit of `limits.listedSessions`
    from its first `put` until the `drop` at its end settles, for all its
    calls, however idle its listing; a lookup holds one of
    `limits.lookupCalls` until its call settles, left to settle or not.
    A `put` of a session holding none finding no unit free is `BUSY`, and
    a lookup finding none 503 `busy`, without a call. So however many
    sessions come and go while the directory stalls, at most
    `listedSessions` sessions' calls and `lookupCalls` lookups' calls are
    outstanding, and sessions holding every listing unit leave lookups
    served. `listedSessions` defaults to a Relay's own `sessions` bound
    (1024), so that every session it holds may list;
  - each session's calls are made one after the other: while one of a
    session's calls has not settled, its next listing is `BUSY` without a
    call, and its end's `drop` is made once that call settles, so that a
    `put` settling late is dropped after it, never left in force;
  - a session that gave no listing (it holds no unit) drops nothing at
    its end. A session a Relay restored under hibernation
    (`RelaySession.restored`) may hold a listing given before: it takes a
    unit as it is told `registered`, or, a saved session its Relay could
    not go on with, as it is told `ended`, if one is free, and its end
    drops; if none is free its listing is left to the directory's own
    expiry (on Cloudflare, its lease), unless it gives one again, which
    takes a unit as any first `put` does.

  The list options are checked by their length before any of them is
  read (`origins` at most 16, `trustedProxies` at most 64), as is
  `RelayConfig.services` by its size.
- Cloudflare relay (`ts/packages/relay-cloudflare`): `DISCOVERY=on`
  serves it, with `DISCOVERY_ORIGINS` (comma separated) and
  `DISCOVERY_SAME_NETWORK`; either without it, or one discovery refuses,
  is a configuration error (500). Each Network's object serves its Nodes'
  listings into one directory object, `DiscoveryDirectoryObject`, which
  answers `/nearby` and `/reach` (the Worker routes them there), so that
  nearby sees every Network's sessions. It holds the listings in memory
  and in its storage, so that they outlive it in memory; each listing is
  on a lease of **3 min** that the session's Network object renews at
  every sweep (a minute apart), so that the listings of a session that
  ended unseen (its object left memory while it was busy, or failed)
  lapse. Each lease's end is stored with its listing, renewals included:
  the object coming back into memory takes each listing on the lease it
  had, and drops from its storage those whose lease ended meanwhile, so
  that reloads renew nothing. A renewal names at most as many sessions as
  the directory holds listings. The client address is `CF-Connecting-IP`. A Network object leaving
  memory loses only each session's listing count and open-stream flag,
  which start again when it comes back.
- TypeScript: subpath `@openvandra/keywire/discovery` for browsers: `nearby(relay)`
  and `reach(relay, typed)` take a relay's `wss` (or `ws`) URL, ask its
  `https` (or `http`) twin, and check every answer strictly (at most 16
  Nodes, ids and key 32/16/32 bytes of hex, `name` and `networkName`
  valid names or `""`, `info` at most 64 bytes, response at most 9169 bytes);
  `normalizeReach`. A relay answering 429 or 503 is a `KeywireError` with
  code `busy`; 404 is `undefined` from `reach`.

## Tests

- Codes: alphabet, length, uniformity; normalisation vectors shared by Go
  and TS.
- Listing: each field at and past its bound; length over 6284 refused; a listing with every field at its bound, four name records of 1536 bytes included, fits
  before allocation; a stalled sender reset at 5 s; trailing bytes after
  the message; malformed and unverifiable nested records; a second
  concurrent stream and the 7th listing in a minute refused before
  verification and answered `BUSY`; the Node recovering after `BUSY` and
  sending only its latest listing; each result encoded and decoded
  strictly, with malformed or late results counted as `BUSY`; only
  `COLLISION` causing a redraw, and the 3-redraw cap; concurrent
  replacements leaving one whole listing; a
  colliding or invalid listing leaving the previous one; withdrawal; a
  replaced session's end not removing the replacement's listing; a relay
  without discovery resetting with code 1 and the Node stopping for it; guest and member sessions
  refused service 6.
- Go client: against a relay, nearby and reach as listed; no request
  for what is not a code; relay URLs refused as keywire refuses them; 429
  and 503 busy, 404, other statuses and redirects; malformed answers
  (extra, missing or non-string keys, uppercase or short hex, bad names,
  padded, non-canonical, standard or oversized info, info with CR, LF or
  any other character outside the base64url alphabet (which a strict
  decoder may skip), per `testdata/vectors/discovery/info.json`, read by
  the TypeScript client too; bad UTF-8, trailing
  bytes, `null`, 17 Nodes, past 9169 bytes) refused; the largest answer
  vector taken.
- Lookup: a live code found; an expired, withdrawn or replaced one not;
  the session's end removing it.
- Address and network: direct peers; a trusted proxy's single header
  honoured; the header from an untrusted peer ignored; missing, repeated,
  comma-separated or invalid header from a trusted proxy refused (no
  fallback); registration and lookup resolved alike; each policy's cases,
  including unrelated private networks refused by default and an unknown
  address matching nothing.
- Limits: each operator limit taken from `Options.Limits` and refused
  out of range; `PublisherOptions` bounded; the endpoints under a prefix
  through `http.StripPrefix`.
- HTTP: the `/reach` body vectors; a slow body cut at 5 s; 65th concurrent
  request refused; rate limit counted before the body is read; window
  reset; 4096 addresses; requests without an address refused; CORS for a
  listed origin only; `*`, `null`, too long and malformed origins refused
  at start.
- Seams: `RelayConfig.Services` keys other than the Node-to-relay services
  and nil services refused, and the map copied; WatchRelays snapshot and signal with no gap, coalescing,
  cancellation; OpenRelayService refusing other services; Publish across
  reconnects and session replacement, collision redraw, code-1
  suppression, and shutdown while a send is blocked.
- TS: answers past each bound refused; interop against the Go relay (in
  Node: the browsers' test pages are not among the relay's origins).
- TS relay: the Go relay tests' cases above, listing, lookup, address and
  network, limits and HTTP alike, against `DiscoveryService` with the
  TypeScript Relay (`ts/packages/keywire/src/relay-server/discovery/`),
  the largest answer written byte for byte as the vector holds it, a full
  directory answered `BUSY`, and the core hook (`service.test.ts`,
  `hibernation.test.ts`: services checked and copied, owners only,
  `ended` once for a replaced session, the client address resolved, a
  registration kept across hibernation and ended if not restored).
- Interop: a Go Node of a Network of its own, named, publishes with the Go
  `Publisher` to the TypeScript relay and to the Cloudflare relay, and the
  Go client and the TypeScript client find it there, nearby with its
  Network's name and by its code (`go/cmd/keywire-peer -discovery-relay`).
- Cloudflare: the lease, renewal and storage of the directory object; a
  reload past a lease not renewed dropping its listing, and a renewal
  outliving a reload.
- TS relay, directory units: sessions holding every listing unit,
  still up, found by lookups; lookups bounded apart while the directory
  stalls; at the default limits as many listed sessions as lookup calls
  leaving lookups served; sessions churning past `listedSessions`
  while drops stall keep the calls and units outstanding at that bound,
  sessions that gave no listing calling nothing, and recover once the
  directory answers; restored sessions taking a unit when one is free.
- TS relay, directory deadlines: a directory that does not answer gives
  `BUSY` at the listing deadline and 503 at the lookup's, frees the stream
  and the slot, refuses calls past `lookupCalls`, recovers when it
  answers again, and a late `put` after its session's end is dropped;
  oversized list options refused unread.
- Optional: no discovery symbol linked in the examples; no watcher, timer
  or goroutine without it.

### Relay pairing page

Go `discovery.Options.Page` and TypeScript `DiscoveryOptions.page` optionally
name an http(s) pairing page in the shared URL grammar, at most 128 bytes.
The page's origin is allowed alongside the configured origins (without
requiring a duplicate entry). The relay sends it in every listing result,
including BUSY and INVALID. No relay-core message changes.

After a Publish (an empty listing suffices), Go `Publisher.Pages()` returns
`[]RelayPage`, each with `Relay` and `Page`, for current registrations with
a known page, sorted by relay URL. `Publisher.Changed()` is a capacity-one
coalescing signal to read Pages again, closed when the Publisher stops.
Pages are forgotten when the registration ends. This follows RelayWatch's
snapshot-and-signal style with one bounded channel per Publisher.

The relay command accepts `-discovery -page https://pair.example/join`.
The Cloudflare relay accepts `DISCOVERY=on` and optional `DISCOVERY_PAGE`.
