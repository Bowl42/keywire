# Changelog

## Unreleased

- A roster can hold services: Nodes that serve one application and sign no
  membership. An owner grants one with Go `GrantService` (roster kind 8, for
  45 days at most), and names its application (`Grant.App`). A service is
  dialed and registers at relays as an owner is, with the new role
  `RoleService` (`"service"`), but its key lets no one in and removes no
  one. Go `Roster.Services`, TypeScript `services()`, lists them. A member
  can name its application too, `Member.App` and `Peer.App`, as the owner
  that signed it decided. Do not grant a service, or a member with an
  application, until every device of the Network reads these records: an
  earlier version refuses them, and does not open a stored roster that
  holds one.
- The limit of 256 members counts every one whose record is signed by an
  owner that stands, unexpired and not revoked, whether it is admitted yet
  or not; services are counted the same way. Before, records kept out for
  the moment were not counted, and an owner's stolen key could sign enough
  of them that the roster later passed the limit on its own and took no
  change any more, a revoke included. A roster stored with more still opens,
  and takes revokes and removals.
- `Roster.RemoveOwner` copies only what the removed owner signed itself, and
  what an owner it added signed stays as it is. A removal, a retirement or a
  sync of more than 512 records is merged as one, so an owner that signed
  all 256 members and 256 services can be removed. A roster filled to its
  2048 records may still refuse the removal of the owner whose key filled
  it. If an owner it added signed most of them, remove that one first. If
  they are owner-removes, some 2000 of made-up keys, nothing makes room
  again: the Network is lost.
- In a roster sync that passes a limit, owner-adds, removals and revokes are
  merged before the rest, so that members or services past the limit of 256
  no longer hold a revoke off. A roster already filled to its 2048 records,
  with expired member records for one, still takes no revoke.
- Of several revokes of one key, a roster now keeps the latest: the one with
  the highest `seq`, and at the same `seq` the one with the greater record
  id. This holds for a device's own roster, in Go and TypeScript, and for a
  Node's guest rosters, which only Go has. Stored rosters stay as they are.
  - Before, a roster kept the one with the lowest record id, which could be an
    older one. A revocation could then end early, with the older revoke, and
    the revoked key be admitted again until its member record expired. Now a
    revoke holds for its full 60 days, whatever other revokes the key has.
  - Update every device that accepts connections, the owner devices that sync
    the roster, the Nodes that admit guests of other Networks, and the
    devices that push their Network's revocations to them. Until all of them
    are updated, a revoked key may still be admitted again before its member
    record expires: by a device of an earlier version, or by an updated one,
    a Node that admits guests among them, that never got the latest revoke
    because an earlier version dropped it on the way.
  - Updating does not bring back a revoke already dropped. A device's own
    roster gets it by sync from a device that still holds it; a guest roster
    gets it when such a device of the guest's Network pushes again. If none
    holds it, an owner of that Network revokes the key again at once, from an
    updated device: that one keeps the new revoke, but one of an earlier
    version may drop it. So check again once all of the above are updated,
    and if the revoke is gone, revoke the key once more.
  - A device of an earlier version may keep another revoke of a key than one
    of this version. Every sync between the two then sends the records of
    those revokes' signers again, which changes neither roster.
  - In a Network whose genesis owner is retired, with devices of 0.8.0 or
    earlier and of 0.9.0 to 0.10.0 online together, those of 0.9.0 to 0.10.0
    may take and drop a revoke over and over, syncing and storing the roster
    each time, until 38 days after the `seq` of the last member record of the
    key that the genesis owner signed. Update the earlier devices soon: it
    ends once either of the two groups is updated (roster.md).

## 0.10.0

- keywire is now at `github.com/openvandra/keywire`, and its packages have
  new names:

  | Up to 0.9.2 | From 0.10.0 |
  | --- | --- |
  | `github.com/Bowl42/keywire/go` | `github.com/openvandra/keywire/go` |
  | `github.com/Bowl42/keywire/go/state/sqlitestore` | `github.com/openvandra/keywire/go/state/sqlitestore` |
  | `github.com/Bowl42/keywire/go/otel` | `github.com/openvandra/keywire/go/otel` |
  | `@bowl42/keywire` | `@openvandra/keywire` |
  | `@bowl42/keywire-relay-cloudflare` | `@openvandra/keywire-relay-cloudflare` |

  Devices on 0.10.0 and 0.9.2 talk to each other, and stored data stays as
  it is.
  - Go: change every module, and every dependency that uses keywire, at
    once. A program with both names in it panics as it starts, as both
    register the same protobuf files; `go mod graph` shows whether the old
    name is still there.
  - npm: change both packages at once and remove the old ones. With two
    copies installed, `instanceof` on keywire's errors and classes, and
    `isKeywireError`, fail across them.
  - OpenTelemetry: the instrumentation scope is now
    `github.com/openvandra/keywire/go/otel`. Update what filters on it.
- New Go packages under `go/consensus` keep a replicated state machine
  among a network's owner devices: `consensus/raft` orders entries with etcd
  raft and a local write-ahead log, `consensus/group` applies them to the
  application's machine, and `consensus/groupnet` carries them over a keywire
  extension. Nothing uses them unless the application does. See
  [go/consensus](go/consensus/README.md). The Go module now requires
  `go.etcd.io/raft/v3`.
- A Remote (TypeScript) whose Node answers with a frame bound this device
  cannot take now closes, with `error` set to `InvalidExchange`, unless
  another link already serves it; it waited without saying why before. A
  guest's `onError` is told too. An answer cut short is still retried.
- State clients in Go and TypeScript hold each request to the frame bound of
  the link it goes out on, so one too large for that Node fails on its own
  and leaves the connection up. A bound below 65536 is refused.

## 0.9.2

- Same contents as 0.9.1, published again under a new number: the
  0.9.1 tag did not start the npm release, so 0.9.1 is on the Go module
  proxy but not on npm.

## 0.9.1

- A Remote (TypeScript) no longer has a command refused for good, nor
  resent every second, where its mirrors, logs and feeds hold every
  stream the Node takes on the connection. Each link's streams now go
  through a gate that learns the Node's bound from its first refusal
  (code 1 as the stream opens), with no number of its own: past it, a
  stream waits for a place in turn, requests (commands, queries, reads)
  before long-lived streams, and where a request waits, the newest
  subscription gives its place up and resumes from its cursor behind it.
  The gate tries one stream more after 30 s without a refusal, and starts
  unbounded on each new link. `TooManyStreams` is the mux's own refusal
  past `maxStreams`, which the gate takes the same way.
- Go `Limits.ExtensionStreams` now defaults to `MaxStreams` (256), where
  it was 64: a connection serves extension streams up to its own bound
  unless told fewer.

## 0.9.0

- The genesis owner can be retired: Go `Roster.RemoveOwner` of the genesis
  key, from another owner, signs a genesis-retire record (roster kind 7,
  envelope version unchanged) that ends the genesis owner's grants and
  keeps the owners it added, pinned by their owner-adds; once in a
  Network's life. A stolen genesis key then cannot take the Network back,
  nor can an owner it adds, an owner removed, or a second genesis-retire
  of one signer: where retirements conflict, no owner is left
  (`Roster.Orphaned`, TypeScript `orphaned()`) rather than the genesis
  owner. `Roster.Retired` (`retired()`) tells whether it happened. The
  blocked Noise keys of removed owners now come from every ever-owner's
  owner-adds. The NetworkID stays the genesis key's hash.
- A removal no longer fails for records another key signed: a name or
  revoke at seq 2^53 - 1, or a member whose seq lies ahead of this
  device's clock. Each record of a removal takes the signer's own next
  seq; a carried member is renewed for at most 31 days from its new seq;
  a carried grant that still cannot be signed is left out, while the
  owner-remove, genesis-retire and revoke the removal exists for must
  sign.
- Feature bit 2 (reads genesis-retires): every device now states it, so a
  device of this version always states features, and one stating none is
  of an earlier version. A Network guest pushes genesis-retires only to a
  Node stating bit 2, since an earlier Node refuses a whole push for one
  record it cannot read. A dialer now sends its loopback view only when it
  states bit 0 (stream encodings, which alone loopback serves); a view is
  still taken with any features.

### Networks of mixed versions

- A device of an earlier version refuses a genesis-retire (`kind`) one
  record at a time, in roster sync and in credentials alike, takes the
  rest, and keeps counting the genesis owner's grants. The retirement
  holds only on devices that read it, and fully once every device that
  admits connections does: upgrade those before retiring.
- A stored roster holding a genesis-retire does not open on an earlier
  version, so a device that has taken one cannot be downgraded with it.
- The roster digest is unchanged. Between a device that reads
  genesis-retires and one that does not, the digests of the genesis
  signer and of each genesis-retire's signer never match, so every sync
  exchange sends those signers' records again: a bounded amount that
  changes nothing and triggers no further exchange.
- An earlier device states no bit 2 and so is never pushed a
  genesis-retire by a Network guest; it still reads every other record
  of the push. A relay, a statement's signer proof, or a Node meeting a
  Network guest first sees no genesis-retire: those records still chain
  to the genesis key.
- A loopback view now goes only with bit 0, where an earlier version also
  sends it with only bit 1; either version still takes a view with any
  features.

### Known limitations

- Go `Roster.Grant(GrantNetwork)` (a rename) still takes the highest seq
  of every signer, the genesis key's included. A stolen genesis
  key can sign a name at the largest seq (2^53 - 1) and so make every
  later rename fail with `range`. It cannot hold off the retirement
  itself: `RemoveOwner` leaves the re-signed name out past the bound.
- An orphaned Network (`Orphaned`, `orphaned()`), where retirements
  conflict, admits no one and cannot be repaired: the only recovery is a
  new Network.

### Thanks

- @solarhell, whose proposal in #4 led to the genesis-retire record.

## 0.8.0

The Go modules' first release from the rebuilt history (go/v0.8.0,
go/state/sqlitestore/v0.8.0, go/otel/v0.8.0). The npm packages carried
these changes from 0.7.7 to 0.7.11.

- Go `State.Call` makes a command or query from the State's own
  process, for a peer the application authenticated on another
  transport. A registration opts in with the new `Access` bit `Local`
  (commands and queries only; no connection has it). Authorize, the
  payload cap, Admit and WithDeadline apply as for a peer's request, and
  a command runs once per key and replays its outcome. Nothing changes on
  the wire.
- TypeScript: a command no longer waits unsent forever while its Remote
  is connected. One the `watchPending` watchers finished keeping while
  there was no usable link stayed held on every link after; it now goes
  on the next. And a link overdue (silent past its idle timeout) that is
  heard from again, with no new link adopted, now takes the commands it
  refused meanwhile, and the waiting queries: the Remote checks it again
  once a second (one timer, while work found it overdue) and starts it as
  a new link.
- A command can run outside the State's write transaction. Go
  `State.HandleUnlocked` registers an `UnlockedHandler`, whose
  `UnlockedCall` has no `Tx`: it may call `State.Update` as it goes, each
  a transaction of its own, so a command whose work takes long (network
  calls, starting processes) holds up no other write. Its outcome and
  result are recorded in one short transaction once it returned, as for
  `Handle`: accepted, a `*Rejection` recorded, any other error recorded
  as nothing. The key holds as before: a resend waits for the run in
  flight and gets its outcome, and a recorded outcome replays, the
  handler not run again. Its `Update`s are not undone by a rejection or
  an error, and a run that records nothing runs again on a resend, so its
  effects must be idempotent by the key. `Limits.UnlockedCommanding`
  (16 by default, 1 to 4096) bounds those in flight, beside Commanding;
  one more is `busy`. Nothing changes on the wire or for `Handle`.
- A command can answer its sender with a result, so a state change that
  hands something back (the id of what it created, a one-time link) is a
  command and safe to retry. A Go handler sets it with `Call.SetResult`;
  it commits with the outcome, in the handler's transaction, so a resend
  under the same id within OutcomeAge, a duplicate waiting on the command
  in flight and a read-back all get the same bytes, the handler not run
  again. A rejection carries none. Go `Client.CommandResult` and
  `Client.OutcomeResult` return it (`Command` and `Outcome` are unchanged
  and drop it); TypeScript `CommandOutcome` and an accepted
  `OutcomeStatus` carry an optional `result`, which the `Remote` always
  sets on an outcome it read from a Node (empty if the handler set none),
  so a value built by hand as `{ accepted: true }` still type-checks.
- Bound results with two limits. `Limits.MaxCommandResult` (TypeScript
  `limits.maxCommandResult`) bounds one: 512 KiB by default, at most
  16 MiB and the frame bound of the other limits less 128, so the frame
  bound does not change. A handler setting more fails the command
  `internal`, its writes discarded, whatever it returns; a client taking
  more treats the answer as breaking the protocol (`ErrOutcomeUnknown`,
  `Uncertain`). `Limits.MaxOutcomeBytes` (64 MiB by default) bounds the
  results the outcomes hold together: past it a command is `busy`, its
  writes discarded, until outcomes expire.
- Wire: `Accepted` gains `bytes result = 1`, within version 1. An older
  peer skips it; a newer client of an older Node reads an empty result.
- Stores: keeping results is optional. `Store`, `StoreTx` and `Outcome`
  are unchanged, so a store written outside keywire keeps compiling and
  working. A store keeps results by also implementing the new
  `ResultStore` and `ResultStoreTx`, found by type assertion; `MemStore`
  and the SQLite store do, and the conformance suite checks them
  (`OutcomeResultsKept`). With a store that does not, a handler setting
  a non-empty result fails `internal`, nothing recorded, and commands
  setting none work as before. The SQLite store adds a `result` column
  to its outcomes table at Open, within schema 1, so a release before
  this one still opens the same database.

## 0.7.6

- Keep a connection carrying live streams through a long silence, in Go
  and TypeScript. 0.7.5 kept such a connection (one carrying an
  application or extension stream, or a forwarded or relayed connection)
  past a missed liveness probe, but its idle timeout still ended it after
  45 s without a record from the peer. It now ends for silence only after
  a separate kept idle timeout, 60 min by default: Go
  `Limits.KeptIdleTimeout` and `RelayConfig.KeptIdleTimeout`, TypeScript
  `Limits.keptIdleTimeoutMs` and `RelayConfig.keptIdleTimeoutMs`, zero
  taking the default, never shorter than the idle timeout. A connection
  carrying nothing kept still ends at its idle timeout (45 s; 10 s for the
  TypeScript client), and the transport failing (the socket closing, a
  reset from the peer, the relay ending the leg) still ends any at once.
  Pings go on all along, and the stall timeout no longer ends a kept
  connection whose peer has been silent all the while. No wire change.
- A connection silent past its idle timeout and kept only for its streams
  is overdue: new streams take another path, which is dialed if none is
  up; a probe does not close it, it does not hold a better connection
  back from taking over, and past `PeerConns` it closes only after those
  carrying nothing kept. When the path comes back its streams carry on
  where they stopped. TypeScript `Conn.overdue`, `Conn.onOverdue` and
  `Conn.idleBound`, and `ExtensionLink.overdue`, tell of it. A State
  `Remote` leaves an overdue link for new work: it shows `waiting` until
  the next one, and a guest's dials again.
- A relay marks both legs of each forward kept, so neither device's
  session ends for silence while it forwards, up to the kept idle timeout;
  the TypeScript relay's sweep, under hibernation, honours it too.
- What a silent kept connection holds is bounded as before: its receive
  windows (`StreamWindow` per stream, `ConnWindow` per connection), its
  streams (`MaxStreams`), its compression memory (`CompressionMemory`),
  data written ahead (Go: a write waits for credit, at most the stream
  window outstanding; TypeScript: `writeQueue` per stream), one read
  goroutine, at most one write goroutine blocked on the socket while
  records wait, and timers but no goroutine for keepalive and stall; at a
  relay, per forward, two copy goroutines with 32 KiB each, within
  `ForwardsPerSession` and `ForwardsPerNode`; to one peer, at most
  `PeerConns` connections. Only how long it may be held changes.

## 0.7.5

- Keep live streams across a path that is slow for a moment, in Go and
  TypeScript. A liveness probe (after a network change, or before ranking
  a new connection to a peer) that got no PONG within 3 s failed the
  connection whatever it carried; on a relayed or forwarded connection the
  relay then reset the other leg, and the far end's streams ended with
  `mux: stream reset by remote side (code 0)`, mid-transfer, while another
  path to the peer worked. A missed probe now fails only a connection
  carrying no application stream, extension stream or forwarded
  connection; one that does stays, for new streams to avoid while it is
  silent, until its 45 s idle timeout ends it. A relay registration
  carrying forwards is kept the same way. No wire change.
- Name why a connection through a relay or a Node ended, in Go: its
  streams fail with an error saying its path was reset (still a
  `*ResetError` to `errors.As`), and `keywire.conn.down` gives the reason
  `path_reset`. A relay logs why each forward ended (`forward ended:
  carrier`, `requester`, `leg` or `closing`).
- Add Go `observe.Log`, an Observer that writes to a `slog.Logger`, with
  no application content, each connection's end and its reason, each
  stream that did not close gracefully and how it ended, and each limit
  reached, for an application that traces nothing else.

## 0.7.4

- Fix a data race in Go `State.SubscribeFeed`: a context ending while the
  subscription was set up could end it before it was complete.

## 0.7.3

- Let a Node follow its own feeds as peers do, in Go (spec/state.md, 2.10
  Head and Following locally): `State.SubscribeFeed` returns the same
  `FeedSubscription` as `Client.SubscribeFeed`, with the same batches
  (resets, `Missed`, `Synced`), unfiltered and without a connection; and
  `Tx.FeedHead` reads a feed's head cursor in a transaction, so an update
  can read state and the feed's position at one point and a reader follow
  the feed from there, missing and repeating nothing. No wire change.

## 0.7.2

- Choose the path to a peer by measured round trip, not only by class, in
  Go and TypeScript (spec/paths.md, Measured paths). While a peer is in
  use, a device measures each connection to it (median of the last five
  PINGs), brings up forwarded paths through other Nodes reached fast enough
  to possibly win, and moves new streams to one clearly faster — by 20 ms
  and by 30% — through a 10 s window, so that a slow direct path loses to
  a fast forwarded one and jitter moves nothing. Each end chooses alone;
  open streams and subscriptions stay where they are. TypeScript's switch
  between indirect paths now takes the same window instead of moving at
  once. Tuned or turned off by Go `Config.PathRTT` and TypeScript
  `ClientOptions.pathRtt`.
- Forwarded connections a device made are kept beside the one in use (at
  most 2 per peer) while it uses the peer, and let go 30 s after they
  carry nothing. Between owner Nodes this needs the new handshake feature
  bit 1, measured paths, stated by both: a peer without it, such as 0.7.1
  or older, is ranked and retired exactly as before and gets no forwarded
  path brought up.
- State sync runs once per peer, on its primary connection (new Go
  `Conn.Primary`, TypeScript `ExtensionLink.primary`), not on extra paths.
- Go `Config.DisableCompression` now leaves out only the stream encodings
  feature; with `PathRTT.Disabled` too a device states no features.
- Add feeds to the state layer in Go and TypeScript (spec/state.md, 2.10
  Feeds): append-only logs a Node keeps in its own store and appends to in
  its own transactions (`Tx.Append`), so an entry commits with its change
  or not at all. Each reader is served through the feed's filter, pushed
  from a cursor (Go `Client.SubscribeFeed`, TypeScript Remote) or read in
  pages (`ReadFeed`); entries are bounded by count and optionally by age.
  Feeds are new message bodies in wire version 1; a peer that predates
  them is never sent one.

## 0.7.1

- Rebind TypeScript mirrors and log subscriptions as soon as a replacement
  link is ready. Reset obsolete streams and prevent their late batches,
  failures, cleanup and retries from interfering with the current link.
- Reset obsolete command attempts during replay and ignore their late results,
  including when a failed replacement returns to an earlier link. Commands
  held for persistence continue on the current link.

## 0.7.0

- Add optional Go Observers for transport, paths, streams, state requests,
  transactions, synchronization and SQLite operations. Connection and stream
  identifiers support correlation without adding telemetry dependencies to
  the core. The separate `go/otel` module adapts observations to OpenTelemetry
  spans and metrics without registering a global SDK.
- Accept bounded W3C trace context before state requests in Go and TypeScript.
  Go clients can propagate it through an Observer; the OpenTelemetry adapter
  leaves propagation off by default for peers that predate trace contexts.
- Skip well-formed unknown fields within state message bodies while keeping
  the Envelope closed. Bound request trailers before reading them, and check
  request names and admission from the head before reading payloads. Reject
  malformed UTF-8 names and oversized trailers consistently in both languages.
- Give indeterminate transaction failures precedence over replayed outcomes
  and capacity errors, so an unknown commit is never reported as definitive.

## 0.6.4

- LAN discovery by datagram, for networks where multicast DNS does not get
  through: `lan.Scan` asks by UDP multicast to a group the application names
  and by unicast to each host of the device's own local networks (its /24 of
  a larger one, 1024 hosts at most); a Node whose `Advert` sets `Datagrams`
  answers with what its advertisement holds. `lan.Look` asks both ways at
  once. Answers are never larger than queries, go only to local sources and
  are rate limited. spec/lan.md gives the wire format.

## 0.6.3

- Use a pure TypeScript X25519 where WebCrypto lacks it (older WebKit, such as
  Safari 18.1, rejects X25519 with NotSupportedError while supporting the
  rest), decided once by a probe. Hashing, HMAC, AES-GCM and wrapped key
  storage stay in WebCrypto, and wrapped identities stay readable across both.

## 0.6.2

- Support up to 256 relays per owner. Signed rosters keep two bootstrap relays,
  so 0.6.0 and 0.6.1 peers are unaffected; the complete list travels as
  expiring relay hints on authenticated optional mux service 9 and is merged
  with the signed relays.
- Store complete relay lists beside the legacy relay file, which older binaries
  still read; a sidecar whose bootstrap content hash no longer matches is
  ignored with a warning.
- Bound relay registration, relay dialing and probes independently, so dead
  relays delay neither direct paths nor peer dials; cap STUN fan-out.
- Keep displacement backoff across network changes and retry refused services
  slowly; release idle TypeScript relay carriers.

## 0.6.1

- Add optional native IPv4 locality proofs for dialing a pinned remote Network's
  node. Go `locality` discovers and challenges an observed LAN source; TypeScript
  verifies native proofs and guards anonymous dials by expiry and current local
  prefixes. No existing roster or handshake format changes. Responding is
  unsupported on Windows; discovery callers may still use `Find` there.

## 0.6.0

- Go: add optional `dialpolicy.WithPolicy` connect-time IP/port checks across
  WebSocket, discovery and UPnP HTTP dials, with `dialpolicy.Public` to refuse
  local/private destinations and a callback for trusted exceptions. No policy
  preserves existing destination access.
- Breaking behavior change: Go WebSocket dials no longer follow HTTP redirects.
  Supply the final endpoint URL. Discovery and UPnP already refused redirects.
- TypeScript discovery continues to refuse redirects; platform WebSocket
  address/redirect controls remain unavailable and are documented explicitly.
