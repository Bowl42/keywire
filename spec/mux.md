# Records and stream multiplexing

<!-- Source: go/conn.go, go/internal/mux/frame.go, go/internal/mux/session.go, go/internal/mux/stream.go, go/internal/mux/service.go, go/internal/mux/service_reply.go, go/internal/mux/rtt.go, go/service.go, go/network.go (DefaultLimits), go/network_watch.go -->

## Record layer

After a handshake every path message is exactly one Noise transport
message, and its plaintext is one **record**:

```
path message = AESGCM(k, n, ad = empty, record) ; 16-byte tag
record       = frame | frame | ...               ; 1 to 65519 bytes
```

- A record is 1 to **65519** bytes (65535 minus the tag). An empty record,
  a longer one, or a message that fails to decrypt ends the connection.
- Nonces count path messages per direction from 0 (after a pairing, the
  responder's start at 1: handshake.md).
- A record holds one or more whole frames; a frame never spans records.

## Frames

```
type(1) | stream_id(uvarint) | body
```

| Type | Name | Stream | Body |
|---|---|---|---|
| 0 | DATA | not 0 | `length(uvarint) \| payload(length)` |
| 1 | OPEN | not 0 | none |
| 2 | WINDOW | any | `increment(uvarint)` |
| 3 | CLOSE | not 0 | none |
| 4 | RESET | not 0 | `code(uvarint)` |
| 5 | PING | 0 | `opaque(8)` |
| 6 | PONG | 0 | `opaque(8)` |
| 7 | GOAWAY | 0 | none |

A uvarint is unsigned LEB128 (7 bits a byte, least significant first, the
high bit set on every byte but the last) in its shortest form: a last byte
of 0x00 after another byte is refused. Its value is at most **2^53-1**, so
that it takes at most **8** bytes and every implementation holds it
exactly; an API MUST NOT let an application send a larger reset code. A
WINDOW increment is at least 1.

A frame shorter than two bytes, a uvarint that is truncated, longer than its
shortest form or beyond 2^53-1, a WINDOW of 0, an unknown type, a body that overruns the
record, or a frame on a stream its type forbids is a protocol error. A
protocol error ends the connection: the receiver closes the path without
sending anything further. A connection ends when its path closes, or by
draining (below).

## Streams

- The side that sent the first handshake message (the **dialer**) opens
  odd stream ids from 1; the other side even ids from 2. Each side's ids
  increase by 2.
- A side opens a stream by sending OPEN. The receiver MUST reject (protocol
  error) an OPEN with its own parity or with an id not greater than the
  peer's previous OPEN.
- A frame for a stream id that was never opened is a protocol error. A
  frame for a stream that has ended is ignored, except that a DATA frame's
  length is still returned to the connection window.
- CLOSE ends the sender's direction (half close). DATA after CLOSE, or a
  second CLOSE, is a protocol error. A stream ends once both sides have sent
  CLOSE, or on RESET in either direction.
- RESET aborts both directions; the receiver discards buffered data and
  sends nothing back. A stream whose OPEN was never sent is dropped without
  RESET.

### Draining

GOAWAY says its sender opens no further streams on the connection, which
lets a side move to another connection to the same peer without cutting
the streams it has.

- A side sends GOAWAY at most once, and only after the OPEN of every
  stream it opened: no OPEN of its own follows it.
- A side that receives GOAWAY opens no further streams on the connection
  and, unless it has already, sends its own GOAWAY at once.
- Every OPEN received before the peer's GOAWAY is handled as usual. An
  OPEN after it, or a second GOAWAY, is a protocol error. All other frames
  carry on as before.
- A side is **drained** once it has written GOAWAY, received the peer's,
  and every stream has ended. It then sends a PING of its own after
  everything else it wrote and, on the PONG to that PING, which shows the
  peer has read all of it, closes the path. A PONG to an earlier PING does
  not do.
- A side that has sent GOAWAY and whose streams have all ended counts the
  path's closing, however it comes, as the normal end of the connection.
- *Informative:* streams open when GOAWAY is sent may run on for as long as
  their applications keep them; an implementation may bound that with a
  deadline after which it closes the path.

### Reset codes

| Code | Name | Meaning |
|---|---|---|
| 0 | cancel | abandoned without error; also the code for failed internal exchanges |
| 1 | refused | not accepted: service unknown, limit reached, no service byte in time, or connection restricted |

Applications may use any other code on their own streams; it is delivered
unchanged.

### Services

The first payload byte of every stream is its **service** number; the rest
is the service's data. On a connection whose handshakes stated the stream
encodings feature, a stream of service 0 or 16 to 255 has an **encoding**
byte right after it, which the receiver awaits before routing the stream
(compression.md); core services never have one. The opener sends OPEN and a DATA frame starting with
that byte. The receiver routes the stream when that byte arrives; if it has
not arrived **5 s** after OPEN, or CLOSE comes first, the receiver resets
the stream with code 1. An unserved service is reset with code 1. The
service byte counts against the flow-control windows like any data.

| Service | Opened by | Purpose | Spec |
|---|---|---|---|
| 0 | either | application streams | - |
| 1 | either roster device | roster sync | roster.md |
| 2 | device, to a Node or relay | forward request | paths.md, relay.md |
| 3 | Node, to any device; relay, to a Node | incoming forwarded connection | paths.md, relay.md |
| 4 | guest, to a Node | invite redemption | guest.md |
| 4 | relay, to a Node | incoming pairing (pattern 2) | relay.md |
| 5 | relay, to a Node | incoming knock (pattern 3) | relay.md |
| 6 | Node, to a relay with discovery | discovery listing (optional) | discovery.md |
| 7 | device, to a device | WebRTC offer | paths.md |
| 8 | Network guest admitted with a share, to a Node | revocation push | guest.md |
| 9 | admitted Network members | relay hints | relay-hints.md |
| 10 | Node to terminal relay | transit registration v1 | corridor digest |
| 11 | terminal relay to Node | transit delivery v1 | forwarded stream |
| 12-15 | - | reserved for the core | - |
| 16 | either roster device; Node or guest, if the Node's State registers for guests | State (an extension), by default | state.md |
| 17-255 | either roster device; Node or guest, if the Node's extension serves guests | extensions | guest.md |

Service numbers are 0 to 255, the whole byte. Services **0 to 15** are the
core's; those the table above leaves unused are reserved for it, and a
stream naming one is reset with code 1, as any unserved service.

### Extensions

Services **16 to 255** are kept for **extensions**: protocols defined outside
keywire's core and served only by devices whose application includes them.
keywire's core serves none of them; State (state.md) is the one extension
keywire defines, on service 16 by default.

- An application claims each extension service at most once; claiming a
  service below 16, or one twice, is an error before any connection.
- Extensions run on connections between devices of the Network, neither a
  guest. A device resets with code 1 an extension stream opened while
  either device is not admitted to the roster, or of a service it does not
  claim.
- An extension may also **serve guests**, an opt-in of its own, off by
  default. A Node's extension that does runs on the connections of guests
  admitted with a share (guest.md) as on those of admitted devices: it
  serves their streams, sees the guest's identity and the share's grant
  with each, and decides from them what the guest may do. A Node resets
  with code 1 an extension stream on a guest connection whose service no
  extension serving guests claims, and every extension stream on the
  connection of a guest admitted only to redeem an invite.
- On its connection to a Node, made with a share, a guest may open a
  stream of any extension service, and takes those the Node opens; what it
  speaks is its own choice. It resets with code 1 any extension stream on
  a connection made without a share.
- An extension is told as each connection it runs on is established, and
  which side dialed it, and as it ends; it may open streams of its own
  service on it. A connection to a device admitted only after it was
  established is told of at its first extension stream, before that stream
  is served.
- Serving an extension stream never holds up the connection's other
  streams. A device may bound the extension streams it serves at once on
  one connection, and a guest those the Node opened that it has not yet
  taken; either resets with code 1 one past the bound.
- An extension is **attached** once, as the device's Network or Client is
  made: last, after every other setting is checked and the roster is
  watched, before any connection. It is given the device's static key and
  a **role feed** of its own: the device's own role (owner, member or
  none), a generation that is 1 at attach and rises on every change of
  the role, and the generations at which it last became an owner and last
  became admitted (1 if it was at attach, else 0); and a roster count,
  1 at attach, that rises by one whenever whom the roster admits changes:
  a device added, removed or revoked, an owner's conflict, a member's
  expiry or renewal, or guests closed for a share, a revocation of their
  Network, or a forgotten guest Network (guest.md). A record that admits no
  one anew (the Network's name, a node's endpoints) leaves it. All are at
  most 2^53−1, past which the feed ends instead. A change is signalled
  after the generation or the count rises, coalesced. The feed ends, finally, when the
  Network or Client closes or fails to be made; if an attach fails, every
  feed made ends and nothing the constructor started remains. The role is
  taken anew on each roster change and on the periodic admission check,
  as a member's standing lapses with no roster change.

  *Informative (Go).* `Extension.Guests` opts in to serving guests.
  `Limits.ExtensionStreams`, default **64**, bounds both, all extensions
  together. `Extension.Attach` takes an `Attachment{Self, Role}`; the
  `RoleFeed` gives `State()` (`RoleState`, any goroutine) and `Changed()`,
  a channel of capacity 1 for the one extension, closed after
  `State().Closed` is set. An admitted device opens an extension stream to
  another with `Network.OpenExtensionStream(ctx, key, service)`, over the
  best connection to it, connecting first if there is none, as
  `OpenStream` does; this Network must declare the service, and the
  connection chosen must run extensions. A guest opens extension streams
  with `Conn.OpenExtensionStream` and takes the Node's with
  `Conn.AcceptExtensionStream`.

  *Informative (TypeScript).* `Extension.attach` takes an
  `Attachment{self, role}`; the `RoleFeed` gives `state()` and
  `onChange(f)`, at most 16 listeners, each called a last time with
  `state().closed` true when the feed ends. An admitted device opens an
  extension stream to another with `Client.openExtensionStream(key,
  service)`, over the best connection to it, as `openStream` does. A guest opens extension streams with
  `GuestConn.openExtensionStream` and takes the Node's with
  `GuestConn.acceptExtensionStream`, bounded by `limits.extensionStreams`,
  default **64**.

## Flow control

| Window | Initial | Maximum |
|---|---|---|
| per stream, each direction | 1 MiB (1048576) | 16 MiB (16777216) |
| per connection, each direction | 4 MiB (4194304) | 64 MiB (67108864) |

- A sender starts with the initial credit, per stream and per connection,
  and may have at most its credit of DATA payload unacknowledged. DATA
  beyond the credit the receiver has granted is a protocol error.
- WINDOW on stream 0 grants connection credit; on another stream, stream
  credit. A WINDOW that would raise the sender's credit above the maximum
  is a protocol error.
- A receiver chooses its window, from the initial to the maximum, and may
  grant credit beyond what was consumed only to widen the window to it.
- *Informative:* receivers return credit as the application consumes data,
  in increments of at least 1/8 of the window (128 KiB per stream, 512 KiB
  per connection, at the initial windows). A receiver with a wider window
  grants the rest of it with the first such increment, so a sender reaches
  the wider window within one round trip. The service byte, data discarded
  by a reset and data arriving for an ended stream count as consumed. No
  stream WINDOW is sent once the peer has closed that direction. A peer
  MUST NOT depend on when credit returns, only that it does not exceed the
  maximum.
- *Informative:* over a path with round trip RTT, one stream carries at
  most its window per RTT: 1 MiB per 100 ms is about 10 MiB/s.

## Keepalive and timeouts

- Each side sends a PING with 8 random bytes when the session starts and
  every **15 s**, or every **2 s** when the peer is an owner Node or the
  side measures the connection (paths.md, Measured paths). The
  receiver answers each PING with a PONG echoing that PING's bytes, in the
  order the PINGs were read, so two PINGs read before the first answer is
  written get two PONGs. It keeps at most **4** unanswered PINGs; past
  that, the oldest go unanswered. Earlier receivers answered only the most
  recent PING, so a sender treats a PING that gets no PONG as a miss, never
  as a protocol error. A PONG that matches no outstanding PING is ignored.
  A side need not ping at all (a hibernating relay does not, relay.md) but
  MUST answer.
- A side closes the connection after **45 s** with no record from the peer
  (the **idle timeout**), unless it carries a **kept** stream, one whose
  loss matters: an application or extension stream, or one carrying a
  whole connection (a forwarded or relayed path, at either end and at the
  relay or Node joining its legs). A connection carrying one is closed
  only after **60 min** with no record from the peer (the **kept idle
  timeout**), the transport failing aside (the socket closing, a reset
  from the peer, the relay ending the leg), which ends it at once. Both
  are settings of each side (Go `Limits.IdleTimeout` and
  `Limits.KeptIdleTimeout`, TypeScript `idleTimeoutMs` and
  `keptIdleTimeoutMs`, a relay's `KeptIdleTimeout`); the kept one is never
  the shorter. A side keeps pinging all along.
- A connection silent past its idle timeout and kept only for its kept
  streams is **overdue**: new streams take another path (paths.md), and
  those it carries resume as the path comes back.
- *Informative:* a side also closes it if it has had data waiting for
  connection credit for **30 s** (the peer stopped reading), though not
  while the peer has been silent that long and the connection carries a
  kept stream: a silent path is no peer that stopped reading, and that
  one is left to the kept idle timeout. A side fails the connection when
  an explicit liveness probe gets no PONG within 3 s, unless it carries a
  kept stream: that one too is left to the kept idle timeout, so that a
  path slow for a moment cuts nothing. Other records from the peer do not
  answer a probe.

## Limits

| Limit | Value | Effect |
|---|---|---|
| Open streams per connection (both sides together) | 256 | further OPENs are reset with code 1 |
| Streams opened by the peer not yet taken by a service | 32 | further OPENs are reset with code 1 |
| Pending refusals | 256 | a peer that keeps opening while that many resets are queued is a protocol error |
| Record | 65519 bytes | |
| Service byte wait | 5 s | reset with code 1 |
| Keepalive | 15 s (2 s to an owner) | |
| Idle timeout | 45 s | |
| Kept idle timeout | 60 min | while a kept stream is open |

*Informative:* senders interleave streams in turns of at most 16 KiB, and
place pending PING, PONG, RESET and WINDOW frames ahead of DATA in a record.

## Length-prefixed messages on a stream

Several services carry protobuf messages, and forwarded connections carry
whole path messages, on a stream as

```
length(4, big-endian) | message(length)
```

| Use | Maximum length |
|---|---|
| roster sync (service 1) | 65536 |
| State (service 16) | the receiver's State frame bound (state.md, 5.4) |
| invite redemption (service 4) | 65536 |
| revocation push (service 8) | 65536 (and at least 1) |
| forwarded connection, WebRTC signalling (framed stream) | 65537 |

A length over the maximum ends the stream. For framed streams a zero length
is a valid empty message.
