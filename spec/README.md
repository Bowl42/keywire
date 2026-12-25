# keywire protocol specification

This directory specifies the keywire wire protocol: what a new
implementation must send, accept and refuse to interoperate with the Go and
TypeScript implementations in this repository. The Go implementation
(`go/`) is the reference; where this text and the Go code disagree, the code
wins and the text is a bug.

keywire connects the devices of one **Network**. A Network is a set of
**owners** (Nodes, which hold an Ed25519 signing key and sign membership)
and **members** (devices admitted by an owner's signed record). Every device
has an X25519 Noise static key that is its identity on the wire. Devices
connect over a **path** (WebSocket, WebRTC data channel, or a stream
forwarded by a Node or a relay), run a Noise handshake bound to the Network
and the application, then multiplex streams over the encrypted channel.

```
application streams (service 0) | roster sync (1) | forward (2, 3) | extensions (16-255) | ...
---------------------------------------------------------------------------
optional per-stream compression, services 0 and 16-255   (compression.md)
---------------------------------------------------------------------------
stream multiplexer: frames in records                     (mux.md)
---------------------------------------------------------------------------
Noise transport messages, one record per path message     (handshake.md)
---------------------------------------------------------------------------
path: WebSocket | WebRTC data channel | framed stream     (paths.md, relay.md)
```

## Documents

| File | Contents |
|---|---|
| [identity.md](identity.md) | Keys, NetworkID, NodeID, application identifiers, names, every domain-separation string |
| [handshake.md](handshake.md) | Noise patterns, cipher suite, prologues, handshake payloads, pairing, pairing code, knock |
| [roster.md](roster.md) | Signed records, canonical payloads, ownership, admission, retention, limits, credentials, roster sync |
| [guest.md](guest.md) | Tokens (shares and invites), guest handshake, invite redemption, anonymous guests |
| [mux.md](mux.md) | Record layer, frames, stream ids, services, flow control, keepalive, close and reset codes |
| [compression.md](compression.md) | Features stated in handshakes, the encoding byte, compressed streams (deflate blocks), compression and security limits |
| [paths.md](paths.md) | WebSocket, framed streams, WebRTC, STUN, port mapping, path selection |
| [state.md](state.md) | State (an extension): owned and shared collections, commands, logs, queries, blobs, channels, stores, wire, limits |
| [remote-reach.md](remote-reach.md) | Optional native `locality` package: fresh source-bound proof before dialing a pinned remote node on the LAN |
| [lan.md](lan.md) | Advertising and discovering Nodes over multicast DNS (optional) |
| [discovery.md](discovery.md) | Reach codes and nearby listing at a relay, for a web page to find a Node (optional) |
| [nodekit.md](nodekit.md) | Library helpers whose rules applications rely on: endpoint merging |
| [relay.md](relay.md) | Relay admission, RelayWelcome/RelayHello, registration, forwarding, pairing and knocking through a relay, HTTP endpoints |

Wire messages are defined in `proto/keywire/v1/*.proto` (package
`keywire.v1`, proto3). This specification does not repeat their field
lists; it states how and when each is used and the limits applied to it.

## Conventions

- **Byte order.** Every fixed-width integer outside protobuf is big-endian
  (length prefixes, pairing-code arithmetic). Ed25519 scalars and X25519 /
  Ed25519 encodings are little-endian as their RFCs define.
- **Layouts** are written `a(n) | b | c`: concatenation, with `(n)` a size in
  bytes. A quoted string is its ASCII bytes with no terminator; `0x00` is a
  single zero byte written explicitly where present.
- **Hex** is lowercase, when produced and when read (URLs, JSON, flags):
  uppercase hex is refused.
- **Lengths.** KiB = 1024 bytes, MiB = 1024 KiB. "At most N" is inclusive.
- **Varints** are protobuf base-128 unsigned varints (uvarint) in their
  shortest form, at most 10 bytes; mux.md bounds its own further.
- **Protobuf messages** from a peer are decoded in one form only. A field
  the message declares has its declared wire type, appears at most once
  unless repeated, never carries its default value (0, false, empty), and
  holds a value in range: a bool 0 or 1, an enum 0 to 2^31-1, a string
  valid UTF-8. Fields appear in ascending order of their numbers. A field
  the message does not declare is checked for being well formed and then
  ignored: this is how later versions add fields. Groups and wire types 3,
  4, 6 and 7 are refused. A message failing any of this is malformed, and
  whatever carried it is refused. Roster record payloads are stricter still
  (roster.md).
- **Times** in records and tokens are Unix milliseconds.
- **URLs** devices exchange (record endpoints and relays, configured
  relays) take one grammar: `ws` or `wss`, at most 128 bytes.

  ```
  url    = scheme "://" host [ ":" port ] [ path ]
  host   = name | ipv4 | "[" ipv6 "]"
  name   = label *( "." label )        ; lowercase; the last label not all digits
  label  = 1*63( a-z | 0-9 | "-" )     ; not starting or ending with "-"
  ipv4   = four decimal octets 0-255, without leading zeros
  ipv6   = RFC 5952 canonical text, no zone, not IPv4-mapped
  port   = 1-65535, without leading zeros
  path   = "/" *( unreserved | "/" )   ; unreserved = A-Z a-z 0-9 - . _ ~
  ```

  No user info, query or fragment. Vectors: `testdata/vectors/urls.json`.
- **Refusal.** Unless a section says otherwise, a responder that refuses a
  handshake closes the path without sending anything.
- **MUST/SHOULD** carry their usual meaning. Behaviour marked *informative*
  is what the reference implementation does but a peer cannot observe or
  need not match.
- Unclear points are marked `TODO(spec):`.

Applications are generic: examples use the application identifier
`example.chat`.

## Versioning

This is version 1 of the protocol. Every version mark is 1:

| Where | Value |
|---|---|
| First byte of a dialer's first path message | `0x01` |
| First byte of a roster record or token envelope | `0x01`, also bound into the signed message |
| WebSocket subprotocol | `keywire.v1` |
| Domain-separation strings | suffix `v1` (see identity.md) |
| Protobuf package | `keywire.v1` |

A responder MUST refuse (close without reply) a first message whose version
byte is not `0x01`, and a reader MUST reject an envelope whose version byte
is not `0x01`. The version and pattern bytes are bound into the Noise
prologue, so a peer of another version cannot complete a handshake. A
WebSocket peer of another version is told apart by the subprotocol
(paths.md), before any handshake. There is no version negotiation;
optional features are stated in handshakes as a bit set, and a peer that
states none runs without them (compression.md).

## Test vectors

`testdata/vectors/` holds vectors every implementation must pass. Byte
strings are hex.

| File | Covers | Spec |
|---|---|---|
| `noise/cacophony.json` | `Noise_IK_25519_AESGCM_SHA256` and `Noise_XXpsk3_25519_AESGCM_SHA256` handshakes and transport messages, from the independent cacophony suite | handshake.md |
| `pairing/codes.json` | Handshake hash to six-digit pairing code | handshake.md |
| `pairing/invites.json` | Pairing with up to 8 open invites: each position matched, with the matching state's hash and transport keys | handshake.md |
| `roster/network_id.json` | Genesis signing key to NetworkID | identity.md |
| `roster/envelopes.json` | Parsing and verifying single envelopes: record id, signer, decoded payload, or the rejection code | roster.md |
| `roster/merge.json` | Multi-step merges: per-input results, `changed`, owners, members, admission, retention, signer digests | roster.md |
| `roster/services.json` | Merges with service records, in the form of `merge.json`: services, their conflicts, expiry, re-signing and digests | roster.md |
| `roster/room.json` | Merges into one roster with room for a member and a service more: which records take it, admitted or not, and which merge is refused `limit` | roster.md |
| `roster/credentials.json` | The credential chain produced for a Noise key from a roster | roster.md |
| `statement/statements.json` | Statements read, signed and verified against rosters and signer proofs | roster.md |
| `guest/tokens.json` | Token verification (accept/reject) at a given time and Network | guest.md |
| `guest/hello.json` | Guest admission of a GuestHello at a serving Node | guest.md |
| `guest/revocations.json` | Revocation sets split into batches, batches merged into guest rosters or refused whole, and admission by the result | guest.md |
| `roster/names.json` | Names taken and refused | identity.md |
| `urls.json` | Endpoint URLs taken and refused | this file |
| `discovery/reach.json` | Typed reach codes normalised, and those that are none | discovery.md |
| `discovery/reach-bodies.json` | `/reach` bodies taken and refused | discovery.md |
| `discovery/answers.json` | The largest `/nearby` answer, within its bound | discovery.md |
| `discovery/info.json` | A Node's info: canonical unpadded base64url, CR, LF and other characters refused | discovery.md |
| `proto/messages.json` | Protobuf messages decoded and refused | this file |
| `mux/frames.json` | Mux frames decoded and refused | mux.md |
| `compress/blocks.json` | Compressed stream blocks decoded and refused | compression.md |
| `compress/encode.json` | The blocks keywire's encoder writes (informative: both implementations match it) | compression.md |
| `state/shared.json` | Shared entries read and refused, hashes, buckets, order, digests, merges, clocks and limits | state.md |
| `state/frames.json` | State frame bounds at the defaults, the maxima and varint transitions | state.md |
| `state/envelope.json` | State envelopes decoded and refused | state.md |
| `state/command.json` | Command digests | state.md |
| `state/blob.json` | Blob hash lists and digests | state.md |

The Noise XX pattern used by relays has no shared vector; it is the same
suite with the XX pattern and no PSK. The relay protocol is covered by the
cross-implementation tests (`ts/packages/keywire/src/test-interop.ts`
against `go/cmd/keywire-peer`), not by vectors.
