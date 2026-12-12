# Paths

A **path** is an ordered, reliable channel of messages between two
devices (or a device and a relay). Handshake messages, pairing keepalives
and Noise transport messages each travel as one path message. Paths are:

| Path | Carries | Maximum message |
|---|---|---|
| WebSocket to a device | one binary WebSocket message per path message | 65537 bytes (2-byte header + 65535) |
| WebSocket to a relay | the same | 65569 bytes (34-byte header + 65535) |
| WebRTC data channel | one data channel message per path message | 65537 bytes |
| Framed stream (a mux stream) | `length(4, big-endian) \| message` | 65537 bytes |

<!-- Source: go/handshake.go (maxWireMessage), go/relay_handshake.go (maxRelayMessage), go/framed_stream.go -->

A receiver ends a path whose message exceeds its maximum.

## WebSocket

<!-- Source: go/internal/wspath/wspath.go, go/network.go (serve, Dial), go/errors.go (ErrIncompatibleVersion), go/relay_server.go, go/relay_url.go, go/internal/roster/scan.go (validEndpoint), ts/packages/keywire/src/ws.ts, ts/packages/keywire/src/errors.ts (failedWith), ts/packages/relay-cloudflare/src/relay-network.ts -->

- The dialer offers only the subprotocol `keywire.v1` and fails a dial
  whose server selects anything else.
- A server selects `keywire.v1` whenever offered. A client that did not
  offer it but offered one or more tokens `keywire.v<decimal digits>` runs
  another version of keywire: the server takes it with the first such token
  it offered and at once closes the WebSocket with close code **4002**
  (reason `incompatible version`), reading nothing from it. Any other
  upgrade the server refuses, and either side MUST close a connection
  without `keywire.v1` (the server with close code 1002).
- A dialer whose server closes with **4002** fails with a distinct error,
  incompatible version (Go `ErrIncompatibleVersion`, TypeScript error code
  `incompatible-version`), whether the close comes before or during the
  handshake: the server speaks another keywire version. A dial, a pairing
  and a guest or relay handshake report it; a Node no path reaches is
  unreachable, wrapping its last path's failure, which may be this one.
  Nothing else changes: the attempt is retried, if at all, as any failed
  one.
- Every path message is one **binary** message. A text message ends the
  path.
- Servers accept any `Origin`: peers authenticate with Noise, not with
  browser credentials.
- Close code **4001** (reason `replaced`) is sent by a relay to a Node
  session that a newer registration of the same Node replaced (relay.md).
  Any other close, or the TCP connection ending, ends the path.

### URLs

- **Direct endpoints** are the `ws://` or `wss://` URLs in an owner's node
  record (`endpoints`, at most 6, 6 to 128 printable ASCII bytes). Their path
  is the application's choice; keywire serves devices on whatever URL the
  application mounts it. An application that takes knocks on a direct path
  does so at a separate URL of its choosing.
- **Relay URLs** are the base URLs in node records (`relays`, at most 2) or
  configured by the application. A device dials a relay at the base URL
  with one path element appended: the 64-character lowercase hex NetworkID,
  after removing trailing slashes from the base path:

  ```
  wss://relay.example/            -> wss://relay.example/<network-id-hex>
  wss://relay.example/keywire     -> wss://relay.example/keywire/<network-id-hex>
  ```

  The relay takes the NetworkID from the last element of the request path,
  which must be exactly that: 64 lowercase hex characters, with nothing
  after them (relay.md).

## Forwarding through a Node (services 2 and 3)

<!-- Source: go/forward.go, go/forward_accept.go, go/forward_dial.go, go/forward_relay.go, proto/keywire/v1/forward.proto -->

A device connected to a Node can reach, through it, any device of the
Network that Node holds a connection to: another Node, or a member, which
has no address of its own.

A connection is **Node-forwarded** when a Node carries it (not a relay).
Forwarding is one hop: a Node-forwarded connection neither asks for a
forward nor carries one. A connection a relay carries may do both, so that
a device that reaches no Node directly reaches the others, and is reached,
through the one it relays to.

1. The device opens service 2 on a connection to the forwarding Node that
   is not Node-forwarded, and writes the target's 32-byte Noise key.
2. The forwarder answers one status byte (`ForwardStatus`). On anything but
   `OK` (1) it closes the stream after that byte.
3. On `OK` the forwarder has opened service 3 on its best connection to the
   target that is not Node-forwarded (direct, or carried by a relay) and
   copies bytes both ways between the two streams. The device then dials
   the target with IK (pattern `0x01`) as on any path, over a framed stream
   on its service 2 stream.

| Status | Value | When |
|---|---|---|
| OK | 1 | forwarding |
| NOT_ADMITTED | 2 | the key is no device the forwarder's roster admits (an owner not in conflict, or a member), or is the forwarder's or the requester's own |
| UNREACHABLE | 3 | the forwarder has no connection to the target that is not Node-forwarded, or could not open service 3 |
| BUSY | 4 | **8** forwards already on this connection, or **64** through this Node |
| REFUSED | 5 | the forwarder is no Node, the requester is not admitted, or its connection is Node-forwarded |

A relay's service 2 names the target Node by its 16-byte NodeID instead
(relay.md): relays know Nodes, not keys.

A device accepts service 3 only from an admitted owner, on a connection
that is not Node-forwarded, at most **32** at a time per connection;
otherwise it resets the stream with code 0. Over a Node's service 3 it
takes pattern `0x01` only (a relay's service 3 also brings guests,
pattern `0x05`, to a Node; relay.md). The forwarded stream is reset when
either connection ends. The end-to-end connection is the dialer's own: the
forwarder sees only ciphertext.

## WebRTC (service 7)

<!-- Source: go/rtc_path.go, go/rtc_dial.go, go/rtc_accept.go, ts/packages/keywire/src/rtc.ts -->

A device that already has a connection to another device (typically
forwarded or relayed) may offer a peer-to-peer path over it:

1. The **offerer** opens service 7 and, as a framed stream, sends one
   message: its complete SDP offer (UTF-8 text, at most **16 KiB**). The
   **answerer** sends back its complete SDP answer (same bound). Both close
   the signalling stream. ICE is not trickled: each side gathers candidates
   for at most **2 s**, and at most **250 ms** more once its first
   server-reflexive candidate appears, then sends its description with the
   candidates gathered.
2. Both sides create one data channel before the offer: label `keywire`,
   **negotiated**, id **0**, reliable and ordered (the defaults). Each path
   message is one **binary** data channel message; a text message ends the
   path. Implementations MUST accept 65537-byte messages.
3. Once the channel opens, the offerer dials over it with IK (pattern
   `0x01`) as on any path. The answerer takes only pattern `0x01` and only
   from the static key of the device that sent the offer; a guest may not
   use this path.

Rules at the answerer: the offerer must be admitted by its roster; one offer
at a time per connection; at most **16** setups at once per device; the
whole setup is bounded by **15 s**. Refusals reset the stream with code 0.

So that two devices do not both offer, over the indirect connection in
use: a device that is not a Node offers to a Node; of two Nodes, or two
devices neither of which is a Node, the one with the bytewise lower Noise
key offers. Every device answers where it can; a device without WebRTC
resets the stream.

*Informative (Go):* ICE uses UDP over IPv4 and IPv6 only, ignores
link-local addresses (IPv4 and IPv6), and sends up to 50 binding requests per candidate pair
(one per 200 ms).

## STUN

<!-- Source: go/stun.go, go/cmd/keywire-relay/main.go -->

A relay answers STUN Binding requests (RFC 5389) on UDP port **3478** at
the host of its URL: a Binding success response with the request's
transaction id, `XOR-MAPPED-ADDRESS` set to the request's source address,
and `FINGERPRINT`. It answers at most **2000** requests per second and
ignores anything else.

A device gathering ICE candidates uses `stun:<host>:3478` for the host of
each relay it registers at (or, for a browser, is given), then any other
STUN servers the application configures.

## Port mapping

<!-- Source: go/rtc_portmap.go, go/internal/portmap/portmap.go -->

*Informative.* A device may ask its router to forward a public UDP port to
the local port of a peer-to-peer path, trying PCP, then NAT-PMP, then UPnP
IGD, within **3 s**, for a lifetime of **2 h** renewed at half its life,
and removing it when the path closes. A router that refuses is not asked
again for **10 min** unless the network changes. The mapping is advertised
by adding, after the host candidate it maps, a server-reflexive candidate
line to the SDP:

```
a=candidate:keywiremap 1 udp 1694498815 <external-ip> <external-port> typ srflx raddr <local-ip> rport <local-port>
```

(priority `100 << 24 | 65535 << 8 | 255`). Peers treat it as any other
candidate.

## Path selection

<!-- Source: go/peer.go, go/peers.go, go/internal/peers/peers.go, go/network_race.go, go/network_probe.go, go/network_watch.go -->

A device may hold several connections to one peer at once, as paths come
and go. Applications open streams to the peer, not to a connection; these
rules decide which connections carry them.

- **Path class:** a connection is *direct* when it runs over a path of its
  own (WebSocket or WebRTC), *forwarded* when a Node carries it, and
  *relayed* when a relay does, as both ends see it. Direct ranks above
  forwarded, forwarded above relayed.
- **New streams:** a side opens them on a connection on which no GOAWAY
  has been sent or received and that is not silent: of those, the one it
  chose by measured round trip (Measured paths, below) while it stays
  usable, and otherwise the best class, and of equal classes the newest
  (the **class rule**).
- **Between two owner Nodes**, each one process with its key, a side
  ranks its connections to the other by class, then by handshake hash
  (handshake.md) compared as unsigned bytes, the greater first, and sends
  GOAWAY (mux.md) on every one but the highest, alternates aside (Measured
  paths). Before ranking after a new
  connection, it checks with a PING that the older ones still answer, so
  that a dead one is closed rather than kept; one that carries streams is
  not closed for a missed answer (mux.md, Keepalive and timeouts), and,
  silent, takes no new stream. Both sides rank alike and so
  keep the same connection.
- An **overdue** connection (mux.md, Keepalive and timeouts), silent past
  its idle timeout and kept only for its kept streams, is no path for new
  streams, with any device: the side dials again or takes another
  connection to the peer, and the overdue one stays, for what it carries,
  until the path comes back, its streams end or the kept idle timeout
  ends it. A probe after the new connection does not close it, it does
  not count toward the connections going away below, and past
  `PeerConns` it closes only after those carrying no kept stream. The side
  that made it has it go away once another is up, so it ends once its
  streams do.
- **With any other device**, which may run as several processes sharing a
  key, such as browser tabs, only the side that dialed retires, and only
  connections it made: those below the best of all its connections to the
  peer, whichever side made that one (such as a peer-to-peer path the peer
  offered over this side's forwarded connection), alternates aside.
- A connection made while a better one is being chosen, such as a later
  winner of a race, is ranked like any other rather than closed: closing
  it could leave the peer, which ranked it first, with neither.
- A side keeps at most **2** connections to one peer going away while they
  still carry streams, overdue ones not counted. A better connection that would take that past 2 is
  closed instead, and the upgrade waits; idle connections going away end
  at once.
- A connection being revoked (roster.md, Revocation on a live connection)
  is no path from the moment the revocation is taken, though it stays
  open for its last roster sync: no new stream or forward takes it, it is
  not ranked, and the Go API counts it as gone (`Connected`, `Peers`,
  `Path`, `Watch`).

### Measured paths

<!-- Source: go/path_rtt.go, go/peer.go (retire, primaryLocked), go/features.go, ts/packages/keywire/src/paths/measured.ts, ts/packages/keywire/src/client.ts -->

A direct path is not always the fastest: a slow direct path may lose to
one forwarded through a Node both ends reach quickly. So a side measures
the connections it holds to a peer it uses, brings up forwarded ones
beside the one in use, and moves new streams to one measured clearly
faster. Each side measures and chooses alone: the two may send on
different connections, and neither needs the other's choice. Which
connections close stays decided by the rules above, both ends alike.

- **Round trip:** a connection's round trip is the median of its last
  **5** PING round trips (mux.md), once it has **3**. A sample far off
  either way, as behind a burst of data, moves it little.
- **Clearly faster:** a round trip at least **20 ms** and at least **30%**
  below that of the connection new streams take.
- **Moving:** a side compares its usable connections to a peer every
  **2 s**. New streams move to the fastest once it has been clearly faster
  at every comparison for **10 s**, and then stay on it until another is
  clearly faster than it for 10 s, or until it goes away or goes silent,
  when the class rule chooses again. Streams already open stay on their
  connection whatever new streams take, and a connection that carries any
  is not let go (below): moving loses nothing.
- **In use:** a peer to which the side opened a stream in the last
  **5 min**. A choice lapses, back to the class rule, once its peer is not
  in use.
- **Alternates:** a Node-forwarded connection (Forwarding through a Node)
  a side dialed itself, below the best, is an **alternate** while its peer
  is in use: the side keeps at most **2** to a peer, rather than retire
  them, and retires the others as above: the one new streams take, if an
  alternate, counts among them and is kept whatever else comes, then the
  newest. It has an alternate go away once that carries no stream and has
  been neither chosen nor the connection new streams take for **30 s**
  (the window and 20 s more).
- *Informative (Go):* with both ends' alternates, the best and the 2
  going away, a side may hold 1 + 2×2 + 2 = 7 connections to a peer;
  `Config.PathRTT` is refused unless that fits `Limits.PeerConns`
  (default 8). Past `PeerConns`, the connections carrying no stream close
  first, oldest first, then those carrying only streams whose loss does
  not matter, then those carrying a kept stream, overdue or not, and the
  best and the one new streams take last.
- **Between two owner Nodes**, alternates are kept only on connections
  with feature bit 1, measured paths (compression.md), which both sides
  state: on such a connection, a Node-forwarded connection below the best
  is retired only by the side that dialed it, and the other leaves it be.
  A connection without the bit, as with an implementation older than this
  section, is ranked and retired as above by both sides, and a side brings
  up no forwarded path to a peer whose best connection lacks it. Between
  other devices, where only the dialer retires, no feature is needed.
- **Bringing up forwarded paths:** while a peer is in use and the
  connection new streams take has a round trip, a side with room for
  alternates dials the peer through the Nodes it holds connections to
  (Forwarding through a Node), other than those its connections to the
  peer already go through, and only those it reaches in less than a round
  trip that would be clearly faster: a path through a Node takes at least
  the round trip to it. It tries those it reaches fastest, as many as it
  has room for, at most **4** dials at once in all; and looks again
  after **5 min**, then after a wait doubling to **1 h** while nothing
  faster is found, jittered by ±20%. A peer in use again after its choice
  lapsed is looked at at once.
- **Measuring:** while a side holds several usable connections to a peer
  it uses, it PINGs each every **2 s** (mux.md), as it does an owner Node
  anyway, sending none while one sent in the last 4 s is unanswered. On
  each connection that is a PING and a PONG of 10 bytes each way every
  2 s, 26 with the Noise tag.
- **Between paths of one class** the same holds: a side never moves new
  streams at once to a path no better by class, however much faster its
  one probe, but keeps it as an alternate to measure. A device that runs
  no owner Node, where only it retires the connections it makes, may keep
  relayed ones too (TypeScript keeps those it finds while looking for a
  better path for one in use).
- **Primary:** the connection new streams to a peer take is its
  **primary** connection (Go `Conn.Primary`, TypeScript
  `ExtensionLink.primary`); the others are extra paths, of which
  extensions are told as of any connection, and on which they may hold
  back work that is per peer (state.md, 5.3: sync).
- *Informative:* the thresholds are an application's (Go
  `Config.PathRTT`, TypeScript `ClientOptions.pathRtt`): how many
  alternates (at most 4), the gain in ms and in percent (at most 90), and
  the window (at least 2 s); or none of this at all, as before it.
  TypeScript runs no owner Node and states no bit 1.

*Informative (Go).* Dialing a device by key:

- **A Node:** races the direct endpoints of the target first; after a
  **1.5 s** head start (or once all direct attempts fail) also forwarding
  through each connected Node (at most 32) and the target's relays, merging
  signed bootstrap URLs and unexpired owner hints. At most four relay attempts
  run at once; direct endpoints and forwarders start independently.
  Attempts time out after **5 s** (direct) and **10 s** (indirect). The
  first connection made wins; later ones are ranked as above.
- **A member**, which has no address: asks every Node it holds a
  connection to that is not Node-forwarded (at most 32) at once, and dials
  through the first to answer `OK`. If its handshake fails, it tries the
  remaining offers within the same handshake deadline. Once one succeeds,
  later streams are reset before they carry a handshake. If none succeeds,
  the member is unreachable. A member is reachable while some Node holds a connection to
  it: one that keeps connections to the owner Nodes is reached through any
  of them.

Every device keeps connections to the owner Nodes of its roster, at most
32, unless the application makes it passive (Go `Config.Passive`,
TypeScript `ClientOptions.passive`), as to save a battery: a passive
device connects only on demand, and a passive member is reachable by no
one. A device that keeps them:

- dials no relay while it has a connection to the target.
- treats a connection to an owner as suspect after **6 s** of silence and
  dials again; retries with backoff from 2 s to 5 min, jittered by ±20%.
- offers WebRTC over an indirect connection to an owner when the offer
  rule above says it offers; over one to a member, first after **2 s**,
  then after each failure at a wait doubling from **30 s** to **5 min**,
  jittered by ±20%, while that connection is the one new streams take and
  no direct one exists. At most **16** of these offers run at once.

Path selection does not use LAN discovery (lan.md); a device on the same
LAN is reached through the direct endpoints in node records.

## Outbound dial policy (Go)

`dialpolicy.WithPolicy(ctx, policy)` attaches an optional
`func(context.Context, netip.AddrPort) error` to the context supplied to a dial.
It applies to all keywire WebSocket dials (direct, pairing, guest and relay),
discovery HTTP requests, and UPnP HTTP probes using that context. The policy
runs in `net.Dialer.ControlContext`, immediately before every TCP connect,
after resolution, including each IPv4/IPv6 attempt. Return an error to refuse
that destination; callbacks must support concurrent calls. Carry the context
into reconnects and subsequent operations. This does not filter UDP, WebRTC,
STUN, mDNS, or inbound connections.

`dialpolicy.Public(allow func(netip.AddrPort) bool) dialpolicy.Policy` refuses
loopback, RFC1918, fc00::/7, link-local, CGNAT 100.64/10, unspecified and
multicast addresses, unmapping IPv4-mapped IPv6 first. A non-nil `allow`
callback can grant trusted IP/prefix/port exceptions, including LAN peers.
Hostnames are not exemptions: callers should authorize their resolved
addresses rather than trusting a hostname that can rebind. The helper is not
a complete reserved-address registry.

With a policy, keywire uses a fresh direct HTTP transport, with no proxy or
connection reuse across calls. This ensures the policy sees the destination
actually connected to. Discovery's custom HTTP transports are rejected when
a policy is active, rather than silently bypassing it. The caller's HTTP
client timeout and other non-transport settings are retained. Without a policy,
existing proxy and address behavior is retained.

Go WebSocket upgrades never follow HTTP redirects; every 3xx fails the dial.
Discovery and UPnP HTTP requests also refuse redirects. No endpoint is learned
from a redirect. This changes behavior for servers that previously redirected
WebSocket clients; callers must supply the final endpoint directly.

TypeScript discovery already uses `redirect: "error"`. TypeScript WebSocket
paths use the platform `WebSocket` API, which exposes neither a resolved-address
connect hook nor redirect control. They do not implement this Go policy or
guarantee redirect refusal; applications requiring that control must use a
transport/runtime that exposes it or enforce network egress restrictions.

`Config.DialPolicy dialpolicy.Policy` applies the same policy to a Network's
WebSocket connections, including internally scheduled reconnects and guest or
pairing dials. Non-nil context and config policies compose: both must permit
the connect. `WithPolicy(ctx, nil)` leaves ctx unchanged. Anonymous standalone
dials use the context policy. Discovery uses the context passed to each request;
`Config.DialPolicy` does not implicitly configure separate discovery clients.

`Config.DialPolicy` also applies to port-mapping HTTP requests, including
renewal and cleanup. Context policies survive those background operations.
Using the public-address helper with port mapping requires an explicit trusted
gateway exception for UPnP; it does not affect PCP/NAT-PMP UDP packets.

### Managed owner relay paths

Bit 2 in the authenticated Features mask opts into managed relay alternates.
Both ends must also negotiate bit 1 (measured paths) and be owners. An
implementation without this feature keeps its existing selector. A reply
to a zero mask still has a zero mask. Registration, relay and discovery
messages are unchanged.

A controller can test another configured registration for an active relayed
peer under the measured path limits. It can lease a live relay connection
for new streams for up to one minute, conditional on the current connection
ID. Connection IDs are local and never sent to a peer. Stale generations,
unconfigured sites, missing membership and draining paths cannot be selected.
Lease expiry restores the native selector. Existing streams keep their
original connection. Control queries can require an existing connection
and fail if it is lost, without starting a new dial.

A new managed relay cannot displace the usable incumbent on arrival or
win a native RTT comparison. A usable direct connection takes precedence
over a managed relay. Losing the incumbent allows immediate fallback,
including before the next measurement. A lease granted while the peer
was active lasts until its deadline even if the five-minute activity
window ends first. It does not extend that activity window.

The Go missed-heartbeat counter counts sent PINGs unanswered after four
seconds. Replacing the current PING preserves the earlier deadline. A
timely answer to an older PING prevents a miss without completing a
newer probe or changing its RTT. Each session tracks up to four pending
deadlines. Extra PINGs while full still check liveness but are excluded
from loss accounting.
