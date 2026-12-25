# Relay

A relay forwards between devices that cannot reach each other directly. It
keeps no state but its live sessions, serves every application and every Network
(unless configured to admit only some), and sees only ciphertext of the
end-to-end connections it carries.

A **relay session** is a WebSocket path from a device to the relay, a
Noise XX handshake, then the record layer and multiplexer (mux.md) with the
relay as the non-dialer. End-to-end connections run inside mux streams of
relay sessions.

## HTTP admission

<!-- Source: go/relay_server.go, go/relay_url.go, go/relay_config.go, ts/packages/keywire/src/relay-server/relay.ts -->

A device dials the relay's base URL with the NetworkID appended as the
last path element (paths.md). Before the upgrade the relay answers:

| Condition | Response |
|---|---|
| relay closing | 503 `closed` |
| **64** handshakes already pending | 503 `busy` |
| last path element is not 64 lowercase hex characters, or the path ends in `/` | 400 `no network` |
| Network not among those the relay admits | 403 `network not served` |

Otherwise it upgrades to WebSocket (subprotocol `keywire.v1`; a client of
another keywire version is closed with 4002, paths.md). The handshake must
complete within **10 s**.

## Handshake

<!-- Source: go/relay_handshake.go, proto/keywire/v1/relay.proto -->

| Message | Content |
|---|---|
| 1, device | `0x01 \| 0x04 \| network_id(32) \| XX message 1`, empty payload |
| 2, relay | XX message 2, payload `RelayWelcome` |
| 3, device | XX message 3, payload `RelayHello` |

- Prologue: `"keywire" | 0x00 | 0x01 | 0x04 | network_id(32)`, with no
  application identifier (handshake.md).
- `network_id` in the header MUST equal the one in the URL; otherwise, or on
  a non-empty message 1 payload, the relay closes without reply.
- The **binding** is the handshake hash `h` after message 2 (32 bytes). An
  invite presented at the relay is signed over it.
- The relay's static key is not authenticated by anything; devices do not
  pin it. Devices authenticate each other end to end.
- No message follows message 3. An admitted device's session starts the
  record layer; a refused one is closed.

`RelayWelcome` is empty. A device refuses a welcome that is not a
well-formed `RelayWelcome` (README.md), so one with any field it declares
does not pass; fields it does not declare are ignored.

## Admission

<!-- Source: go/relay_handshake.go, go/guest_relay.go, go/relay_pair.go, go/guest_identity.go -->

A `RelayHello` with more than **16** `records` is refused. Otherwise its
shape decides:

### Member, owner or service

`records` only (no `guest`, `invite`, `invite_signature`, `pair_node` or
`knock`). The records are the device's credentials (roster.md). All records MUST be accepted by
an empty roster of the header's Network, which MUST admit the dialer's
static key; a member's or a service's `expires_ms` must exceed now (no
grace).

An admitted **owner** or **service** whose owner-add or service record has a
NodeID, not in conflict, is **registered** under (NetworkID, NodeID) for the
session's lifetime, which for a service ends at its record's `expires_ms` at
the latest. A newer registration of the same (NetworkID, NodeID) replaces
the older session only if it is by:

- the same static key in the same role: the Node restarting, or a second
  process of it;
- the same role and signing key (`subject_signing_key`) by a higher
  owner-add or service record (by `seq`, then record id, as roster.md orders
  them): its Noise key was rotated, and the older session's key is no longer
  the Node's; or
- an owner, where the older session is a service's: an owner keeps its
  NodeID against a service. A service never replaces an owner's session,
  whatever its static key.

The relay closes the replaced session with WebSocket close code **4001**
(`replaced`), waiting at most **1 s** for the close to complete. Any other
Node registering a NodeID already registered is refused after the
handshake, and the registration stays: two owners, or two services, claiming
one NodeID are in conflict in any roster holding both, which admits neither,
and the relay sees only the records each session presented.

*Informative:* a Node whose session was replaced backs off before dialing
that relay again, from 30 s doubling to 5 min, so two processes with one
key do not keep displacing each other. A Node registers at up to 2 relays, as many as its node record lists
and redials after other failures with backoff from 1 s to 1 min (jittered
±20%).

### Guest

`guest` set; `records` and `knock` empty. The guest's identity is checked
as a Node would (guest.md): anonymous with no network or records, or a member of
`guest.network` (not the header's Network) by `guest.records`. Then either:

- `guest.share` is a token, with no `invite` or `invite_signature`; it
  must verify for the header's Network, be a share, and name the guest's
  grantee; or
- `guest.share` absent, `invite` an invite token that verifies for the
  header's Network, and `invite_signature` Ed25519 by its `invite_key` over

  ```
  "<domain> invite relay v1" | 0x00 | binding(32) | grantee_id(32)
  ```

The relay cannot know of revocation; the Node checks it end to end. A guest
session may forward only to the token's `node_id`, and ends at the earlier
of the guest member record's and the token's expiry.

### Pairing device

`pair_node` (16 bytes) set, with no `records`, `guest`, `invite` or
`invite_signature`; `knock` set to pair without an invite. The relay admits
it only while that Node is registered for the header's Network, and within
the session limits below. It asks nothing else of a knock: the Node, which
decides every pairing end to end, may refuse knocks through relays
altogether. *Informative:* a device learns the NodeID and the Node's key
from the application (an invite, a listing it trusts), not from the relay.

The session lasts at most **3 min** and may make one forward at a time,
only to `pair_node`. *Informative:* a pairing device uses a fresh Noise key
for the relay session, so the relay never learns its real key. (In Go,
`Network.PairRelay`; in TypeScript, `pairRelay`.)

Any other shape is refused.

### Session limits

<!-- Source: go/relay_config.go (defaults), go/relay_server.go (attach), go/relay_pair.go -->

| Limit | Default |
|---|---|
| Pending handshakes | 64 |
| Member and owner sessions | 1024 |
| ... per Network | 64 (a replacing registration does not count) |
| Guest sessions | 256 |
| ... per Network they reach | 16 |
| ... of those, per grantee | 8 (anonymous guests count as one grantee) |
| Pairing sessions | 32 |
| ... per Node | 2 |
| ... admitted per Node per minute | 6 |
| Pairing session lifetime | 3 min |
| Forwards in progress per session | 8 (pairing sessions: 1) |
| Forwards in progress to one Node | 64 |
| Handshake timeout | 10 s |
| Session lifetime | 24 h |

Pairing sessions do not count against the member or guest limits. A
session over a limit is closed after the handshake.

## Forwarding (service 2 to the relay)

<!-- Source: go/relay_forward.go, go/forward_relay.go, proto/keywire/v1/forward.proto -->

A device opens service 2 on its relay session and writes the target
NodeID (16 bytes, within **5 s**); the relay answers one `ForwardStatus`
byte:

| Status | When |
|---|---|
| BUSY (4) | the session already has its maximum forwards (sent at once, before reading the id), or the target has 64 incoming |
| REFUSED (5) | a guest or pairing session names another Node |
| UNREACHABLE (3) | no session registered for (header NetworkID, NodeID), or the relay could not open a stream on it |
| OK (1) | the relay opened a stream on the target's session and joins the two |

After a status other than OK the relay closes the stream. After OK it
copies bytes both ways until either stream or session ends, then resets
both with code 0. On the target's session the relay opens:

| Requesting session | Service opened at the Node | End-to-end patterns the Node accepts |
|---|---|---|
| member, owner or guest | 3 | `0x01`, `0x05` |
| pairing device without `knock` | 4 | `0x02` |
| pairing device with `knock` | 5 | `0x03` |

The requesting device then runs the end-to-end handshake as a framed stream
(paths.md) over its service 2 stream. A connection carried by a relay may
itself request forwards from the Node it reaches, and carry forwards that
Node makes to the device at its other end (paths.md).

### At the Node

<!-- Source: go/relay_accept.go, go/relay_pairing.go, go/relay_client.go -->

On its own relay session a Node:

- answers REFUSED to service 2;
- accepts service 3 for at most **32** streams at a time, and services 4
  and 5 together for at most a number of its choosing, **4** by default (in
  Go, `Limits.RelayPairings`); it resets (code 0) beyond those, when it is
  neither an owner nor, for service 3, a service, or when it does not take
  that kind of pairing;
- reads the first framed message and closes the stream unless its version
  is `0x01` and its pattern is allowed for the service (table above).

Which of these pairings a Node takes through relays is the Node's choice
(in Go, `Config.RelayPairing`): by default invites, and knocks only when
the application chose to.

## Services on a relay session

<!-- Source: go/relay_server.go, go/relay_service.go, go/relay_config.go, ts/packages/keywire/src/relay-server/relay.ts, ts/packages/keywire/src/relay-server/service.ts, ts/packages/keywire/src/relay-server/config.ts -->

Devices MUST NOT open any service on a relay session but forwarding
(service 2) and, from a registered owner to a relay with discovery, the
listing (service 6, discovery.md). A relay is no application peer: it resets at once, with code
1, a service 0 stream that any session opens, guest, member or owner
alike; what devices say to each other goes inside the connections it
forwards. Any other service is refused as mux.md says.

The core serves the services a Node opens to a relay (today service 6
alone) only through a generic hook, and knows nothing of what they do:

- Go: `RelayConfig.Services map[byte]RelayService` and
  `RelayConfig.ClientAddr func(*http.Request) (netip.Addr, bool)`.
- TypeScript (`@openvandra/keywire/relay-server`): `RelayConfig.services`, a
  `ReadonlyMap<number, RelayService>`, and `RelayConfig.clientAddr(req:
  RelayRequest): string | undefined`, where a `RelayRequest` is the
  dial's peer address (`remoteAddress`, without a port) and its `headers`;
  the host hands it to `Relay.admit(urlPath, req)`.

Either way a key that is not a Node-to-relay service, or a value that is
no service, fails the relay's construction, and the relay keeps its own
copy of the map. Only an owner session registering its Node (with an
owner-add claiming it) reaches a service: the service is told of it as it
registers (`Registered` / `registered`) and once of its end (`Ended` /
`ended`, a replaced session's too), and is handed each stream of its
service the session opens (`Serve` / `serve`), which it owns, never before
every service has been told the session registered, though the Node may
open the stream first. It sees the
session as a `RelaySession`: Network, Node, key, name, the client address
the resolver gave its WebSocket (none without a resolver), registration
time, whether a relay restored it under hibernation (TypeScript
`restored`), and a copy of the credentials it proved itself with. In Go the
pointer is the session's handle; in TypeScript its `id`, 32 hex
characters drawn per session. Member, service, guest and pairing sessions, and a
relay with no services, refuse service 6 as unserved (reset code 1) and
keep nothing for it. A relay with no services keeps no registration at
all.

## HTTP endpoints

<!-- Source: go/cmd/keywire-relay/main.go, ts/packages/relay-cloudflare/src/index.ts -->

| Request | Answer |
|---|---|
| `GET /healthz` | 200, JSON object with `"ok": true` (the Go relay adds `version` and `sessions`) and `Cache-Control: no-store`; names no Network or Node |
| `/nearby`, `/reach` | only with discovery enabled (discovery.md): in Go, `-discovery`; on Cloudflare, `DISCOVERY=on` |
| anything else | a relay dial (above) |

## Liveness and hibernation

<!-- Source: go/conn.go, go/network_watch.go, go/relay_server.go (wait), ts/packages/keywire/src/relay-server/relay.ts (connLimits, sweep), ts/packages/keywire/src/relay-server/config.ts -->

A relay session follows mux.md: either side closes it after **45 s**
without a record, or, while it carries a forward (whose legs are kept
streams at the relay), after **60 min** (`KeptIdleTimeout`,
`keptIdleTimeoutMs`). A forward's legs end together, when either device's
session ends or either end resets its leg; never for silence alone. A relay that runs continuously pings owner sessions every
**2 s** and others every **15 s**. A relay host may instead **hibernate**:
drop the relay from memory while its sessions are idle and restore them
later, keys and stream state included, behind the same sockets. Such a
relay:

- sends no PING, at the start of a session or after; devices MUST keep
  their own keepalive (they ping a relay every 15 s) and answer PINGs;
- ends sessions silent for more than 45 s (60 min while forwarding) or
  past their lifetime at its
  periodic sweep (about every minute), so a silent session may last up to
  about a minute longer;
- keeps, for a relay with services, each registration's `id`, client
  address and credentials with the saved session: the relay that restores
  it tells its services of it again, with the same `id`, and tells them of
  its end if it cannot go on with it;
- drops what it kept of a session as that ends, does not restore one past
  its lifetime or its peer's expiry, and settles two sessions restored for
  one (NetworkID, NodeID) as registrations are (above), the later of one
  key's being the one left: a replaced session does not come back;
- otherwise behaves identically on the wire.

Every relay closes a session after **24 h** at most, and a guest or pairing
session at its expiry; devices dial again. A relay restart ends every
session.
