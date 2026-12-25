# Stream compression

<!-- Source: go/internal/compress/, go/features.go, go/handshake.go, go/hostsecret.go, go/internal/wspath/, go/stream_compress.go, go/peer.go, go/internal/mux/session.go (encoding byte), ts/packages/keywire/src/compress/, ts/packages/keywire/src/mux/stream.ts, ts/packages/keywire/src/conn.ts, ts/packages/keywire/wasm/ -->

An application may have a stream's data compressed. Compression runs on a
stream's plaintext, under the Noise encryption of the connection (the
ciphertext does not compress), with one compression context per stream
and direction. It is negotiated per connection, requested per stream by
the side that opens it, and can be turned off per direction and per write.

## Features

Each side states the **features** it supports in its handshake as a
`uint64` bit set. The connection's features are the bits both sides
stated; a side that states none (an implementation older than this
section) has none, and the connection runs exactly as without this
section.

| Bit | Value | Feature |
|---|---|---|
| 0 | 1 | stream encodings, with encoding 1 (deflate), this document |
| 1 | 2 | measured paths: between two owner Nodes, a Node-forwarded connection below the best is retired only by its dialer (paths.md, Measured paths) |
| 2 | 4 | genesis-retire records: the side reads them (roster.md, Retirement), so a Network guest may push them to it (guest.md, Revocation push) |
| 3 | 8 | named services: roster sync carries the records services sign (roster.md, Roster sync), and every application stream names its application. No device states it before it does both, so none states it yet |
| 4-63 | | reserved; a side ignores bits it does not know |

Where the features travel, by handshake (handshake.md, guest.md):

| Pattern | Dialer states them in | Responder states them in |
|---|---|---|
| IK `0x01` | message 1: `Credentials.features` (the payload is then never empty) | message 2: `HandshakeReply.features` |
| guest IK `0x05` | message 1: `GuestHello.features` | message 2: `GuestReply.features` |
| pairing and knock `0x02`, `0x03` | message 3: `PairRequest.features` | the ack: `PairAccepted.features` |

- A dialer states its features whenever it has any. A responder states its
  own in its reply **only if** the dialer stated features: a dialer that
  stated none may be older and refuses a non-empty message 2. A responder
  with no features to state sends message 2 as before (empty, an empty
  `GuestReply`, a `PairAccepted` without the field).
- A dialer that stated features takes a message 2 that is empty or a
  `HandshakeReply`; one that stated none still refuses any payload in
  message 2, and refuses a `GuestReply` or `PairAccepted` stating
  features.
- The features are inside the Noise handshake, encrypted and
  authenticated with it: an attacker on the path cannot strip them to
  force a connection without compression.
- Relay sessions (pattern `0x04`) and a relay's links carry no application
  streams and state no features.
- *Informative:* in Go, `Config.DisableCompression` has a device leave
  out bit 0, and `Config.PathRTT.Disabled` bit 1. In TypeScript a device
  states bit 0 only when the application registers the codec from the
  separate entry point `@openvandra/keywire/compress` (the `compression`
  option); without it, its bundle carries no compression code. Both
  always state bit 2, so a device of this version always states features;
  one stating none is of an earlier version.
- *Informative:* bit 2 says what a device reads, not what it may receive:
  a record it cannot read is refused one at a time anywhere else (roster
  sync, credentials), and only a guest's revocation push, refused whole
  for one record, depends on it. An implementation need not tell the
  application what its peers state.

## Loopback

Two devices on one host, over one socket from one to the other, send
faster than they compress: such a connection is **end-to-end loopback**,
and a device may choose not to compress on it (Modes). It is established
in the IK handshake (`0x01`), from what each side sees of its socket:

- A side's **loopback view** is the socket its connection runs directly
  over, when that is a TCP socket whose two addresses are loopback
  addresses (127.0.0.0/8, ::1): 36 bytes, its local address then its
  remote address, each a 16-byte IPv6 address (an IPv4 address mapped,
  `::ffff:a.b.c.d`) and a 2-byte big-endian port. A connection that runs
  over a relay, a forwarding Node, WebRTC, or any path that is not a
  socket of its own has no view.
- The dialer states its view in `Credentials.loopback`, only when it
  states bit 0 (stream encodings, which alone loopback serves). The
  responder states its own in `HandshakeReply.loopback` only when the
  dialer stated one, and only when it states bit 0 itself; a dialer
  refuses a reply's view when it stated none.
- A side refuses (a handshake error) a view of another size than 36
  bytes, one with an address that is not a loopback address, or one
  stated without features. It takes one stated with features but without
  bit 0, as an earlier version sends with only bit 1.
- Mirrored views do not prove one host: a tunnel can listen on one host
  and connect from the same loopback address and port on another, and
  network namespaces each have their own loopback. So each side also
  proves it holds the **host secret**: 32 random bytes the devices of a
  user on a host share, kept in a file only its owner reads (Go
  `Config.LoopbackSecretFile`, by default under the user's cache
  directory), made by whichever device needs it first. A side that can
  neither read nor make it states no view. *Informative:* Go refuses a
  secret file with any group or other permission bit, and on Windows one
  whose ACL allows anyone but its owner, SYSTEM and Administrators (it
  makes the file with such an ACL, inheriting nothing); the default
  directory on Windows is `%LocalAppData%`, which a roaming profile does
  not carry.
- A side's **loopback proof** is HMAC-SHA256, keyed with its host secret,
  of a label, the host's name and 0x00, and the dialer's ephemeral public
  key (the first 32 bytes of message 1): label `keywire loopback dialer`
  0x00 for the dialer's, `keywire loopback responder` 0x00 for the
  responder's. It is bound to the one handshake, and tells nothing of the
  secret. The host's name keeps hosts that share the secret file (a home
  directory on a network file system shares the cache directory) apart,
  unless they share a name too; an application with such homes points
  `LoopbackSecretFile` at a directory of the host's own. The dialer states
  its proof with its view in `Credentials.loopback_proof`; the responder
  states its view and proof in `HandshakeReply` only where it found the
  connection loopback (below). A proof is 32 bytes and goes only with a
  view; any other is a handshake error. A side that states a view and no
  proof is never loopback.
- The connection is end-to-end loopback when both views are of one
  socket from its two ends (each side's local address is the other's
  remote address) and each side's proof is the one its peer computes
  with its own secret. A relay, forwarder, tunnel or proxy on the host in
  between makes a second socket, with other ports, and the views do not
  match; so does a reverse proxy in front of a responder, which sees
  every device as loopback. Devices of other hosts, users or namespaces
  with a filesystem of their own hold other secrets, and compress.
- The views are inside the Noise handshake, encrypted and authenticated
  with it.
- *Informative:* Go knows the socket of a WebSocket it dials or accepts,
  and states its view; TypeScript, whose WebSocket (in a browser or
  Node) does not tell its socket, states none, so its connections are
  never end-to-end loopback.

## Modes

Each device chooses what it compresses of what it sends, on streams that
ask for compression (Go `Config.Compression`, TypeScript
`compressionMode` of dial, acceptPath, pair, guest dialing and Client):

| Mode | Compresses |
|---|---|
| auto (default) | all of it, except on an end-to-end loopback connection |
| off | none of it |
| force | all of it, loopback or not |

- A device that compresses nothing on a connection opens its streams
  with encoding 0, whatever they ask, and writes plain blocks on the
  deflate streams its peer opens, whatever write compression is set to.
- In every mode a device compresses only on a connection with feature
  bit 0, within its memory bound (Limits), and never what is written with
  write compression off. The mode changes neither the features it
  states nor what it decodes.

## Encoding byte

On a connection with feature bit 0, every stream of service 0
(application) or 16 to 255 (extensions) starts with two bytes:

```
service(1) | encoding(1) | data
```

| Encoding | Meaning |
|---|---|
| 0 | none: data is the stream's bytes as they are |
| 1 | deflate: data is a sequence of blocks (below), in each direction |

- The opener sends the encoding byte right after the service byte, in the
  same DATA frame. The receiver routes the stream once both bytes have
  arrived; the **5 s** service wait (mux.md) covers both, and a stream that
  closes after the service byte alone is reset with code 1.
- An encoding byte other than 0 or 1 is a protocol error. (On a
  connection without bit 0 there is no encoding byte: what follows the
  service byte is data.)
- Core services, 1 to 15, never carry an encoding byte and are never
  compressed, on any connection.
- The encoding holds for both directions of the stream. Both bytes count
  against the flow-control windows like any data.
- *Informative:* the opener chooses encoding 1 when its application asks
  for compression, the connection has bit 0 and its mode compresses on
  the connection (Modes); otherwise 0. An application asking for
  compression on a connection without the feature, or where its mode
  does not compress, gets an uncompressed stream, which it can tell by
  asking the stream.

## Blocks

A direction of a deflate stream is a sequence of blocks, each whole before
the next begins:

```
block  = head(uvarint) | body
head   = size * 2 + plain            ; size 1 to 65536, plain 0 or 1
plain = 1: body = data(size)
plain = 0: body = length(uvarint) | deflated(length) ; length 1 to size + 1024
```

Uvarints are those of mux.md: shortest form. A head or length out of
range, or a stream direction ending (CLOSE) inside a block, is a
**compression error**.

- A **plain** block carries `size` bytes as they are. They are outside the
  compression context: neither side's context includes them.
- A **deflate** block carries `size` bytes compressed in the direction's
  context: `deflated | 00 00 FF FF` is a sequence of raw DEFLATE blocks
  (RFC 1951) continuing those of the direction's earlier deflate blocks,
  ending with the empty stored block of a sync flush, whose last four bytes
  (`00 00 FF FF`) are not sent (as in RFC 7692).
- The **context** of a direction is the last 32 KiB (32768 bytes) of data
  carried by its deflate blocks, in order; it is empty before the first. A
  back-reference may reach into it and into the block's own earlier output,
  never further.

### Decoding

The receiver decodes each deflate block on its own, from the context and
`deflated | 00 00 FF FF`, and refuses the block (a compression error)
unless all of these hold:

- every DEFLATE block has BFINAL 0;
- block types are 0 (stored), 1 (fixed) or 2 (dynamic); a stored block's
  LEN and NLEN agree (the bits that align it to a byte are ignored, as
  RFC 1951 has them);
- dynamic code lengths are as RFC 1951 allows: HLIT at most 286, HDIST at
  most 30; the code-length code is complete; a repeat (16) has a previous
  length and no repeat runs past HLIT + HDIST; the end-of-block symbol has
  a length; the literal/length and distance codes are complete, except
  that either may be a single code of length 1 and the distance code may
  have no codes at all (zlib's `puff` rules);
- no symbol is a literal/length 286 or 287, or a distance 30 or 31; a
  distance code is used only where the distance code has codes;
- every distance reaches no further back than the context plus the
  block's output so far;
- the input ends exactly at the end of the empty stored block appended
  as `00 00 FF FF`, and it is the last DEFLATE block;
- the output is exactly `size` bytes, checked as it is produced: decoding
  stops at the first byte past `size`.

A receiver keeps for each direction it decodes: the 32 KiB context, the
block being read (at most 65536 + 1024 + 6 bytes) and its output (at most
65536 bytes). Nothing it holds depends on the compression ratio:
decompressed data is produced a block at a time, as the application
reads.

### Sending

- A sender ends each block with a sync flush and sends it as soon as it is
  made. It never waits for later writes to fill a block, but it may put
  into one block the data of several writes that are waiting together
  (written while the block before was being made, or waited for credit).
  Data of more than 65536 bytes goes in blocks of at most 65536.
- *Informative:* in Go, a write to a compressed stream that has not
  written for 20 µs, with nothing queued, is encoded at once by the
  caller, a block of its own. Writes closer together go into a queue of
  at most 64 KiB, from which a goroutine of the stream's own, running
  only while the queue holds data, takes everything as the next block:
  a burst of small writes goes in blocks of up to 64 KiB, encoded beside
  the application producing it and the connection sending it. A queued
  write returns once its data is queued (the write deadline applies to
  the wait for room); `CloseWrite` and `Close` end the direction after
  what is queued. The gap only chooses who encodes: nothing waits for it.
  What is queued is sent whatever the write deadline; `Stream.Drain`
  waits until it is handed to the connection, at most until the write
  deadline (`os.ErrDeadlineExceeded` past it, what is queued left), for a
  writer that must have its data gone by then.
- *Informative:* Go makes a burst's blocks two at a time, on two cores,
  where its memory bound has room for a second encoder (one per
  connection, counted with its buffers): the first with the stream's
  encoder, the second with the helper set to the first block's last 32
  KiB, which is the receiver's context then. The blocks are as any
  encoder carrying on from that context makes them: the wire is the
  same, and the ratio too. The receiver decodes in order, which then
  limits the burst.
- *Informative:* in TypeScript, a compressed stream's writes made while
  nothing waits for credit are gathered, at most 64 KiB, and encoded as
  one block when the session next flushes (after the current task, as it
  sends records anyway) or once 64 KiB are gathered: the writes of one
  task, awaited or not, share blocks, and a lone write still goes with
  the session's next records. Data written with compression off is never
  gathered with compressed data.
- A sender may choose, for any block, plain instead of deflate: it then
  leaves that data out of its context.
- *Informative:* both implementations send plain what does not
  compress: once their deflate blocks of the last 16 KiB of data come to
  95% of it or more (random data, media, data already compressed come to
  about 100%; JSON and protobuf messages to 13 to 44%), the next 64 KiB
  go plain, then one probe; each probe that fails doubles the plain run,
  up to 1 MiB.
- *Informative:* both implementations take for the next block the credit
  of its largest size (its head, length and `size + 1024`) before
  compressing it, and give back what it did not use, so that a write
  deadline never leaves a block half sent.

### Errors

A compression error on a stream fails its reads with a compression error
and resets the stream with code 0. It does not end the connection.

A receiver may refuse a deflate stream whose next block it has no memory
to decode within its bound: it fails the stream's reads with an error
saying so (Go `ErrCompressionMemory`, TypeScript
`CompressionMemoryError`) and resets the stream with code 1 (refused,
mux.md). It does not end the connection.

## Security

Compression leaks, through the length of what is sent, how well data
compresses together with what the context holds (CRIME, BREACH). An
attacker who can put chosen data into a context that also holds a secret,
and see the lengths on the wire, can learn the secret byte by byte.

What keywire itself sends is never compressed:

- handshakes and their payloads (credentials, pair requests, tokens,
  invites, guest hellos) precede the record layer and are never
  compressed;
- every core service, 1 to 15 (roster sync, forwarding, invite
  redemption, revocation pushes, discovery, WebRTC signalling, relay
  pairing and knocks), carries no encoding byte, so no keywire control
  message ever enters a compression context;
- mux frames themselves (WINDOW, RESET, PING, GOAWAY) are never
  compressed;
- State (state.md, 5.5) compresses only what the application declares
  compressed, per collection or registration, never its own messages
  otherwise, and keeps undeclared collections' sync entries out of the
  compression context.

Contexts are separate per stream and per direction, so data on one stream
never changes the length of another's.

The residual risk is the application's: a stream on which it compresses
both a secret and data an attacker influences, in one direction, can leak
the secret through the block lengths. An application that compresses such
a stream should keep its secrets out of the context (turn write
compression off for them: they go as plain blocks, which the context
never holds), or keep untrusted data on another stream. Even with no
shared context, a single block's length reveals how well that block
compresses; an observer of the path sees record lengths, so compression
also makes traffic analysis of content more precise.

## Limits

| Limit | Value |
|---|---|
| Block size | 1 to 65536 bytes of data |
| Deflate body | 1 to size + 1024 bytes |
| Context (window) | 32 KiB, the DEFLATE maximum |
| Flush | every block |

*Informative:* memory.

- A sender may give an encoder up between blocks and take one up again
  later, set to the last 32 KiB its deflate blocks carried (a DEFLATE
  dictionary): that is exactly the receiver's context, so nothing on the
  wire changes and the ratio does not either. It may also drop that
  context and start again from none, which only compresses less.
- Go, and TypeScript where WebAssembly is missing or refused (below),
  use one encoder of keywire's own, writing the same bytes
  (`testdata/vectors/compress/encode.json`): lazy matching over
  hash chains of a four-byte hash, 8192 heads, chains of at most 32;
  about 190 KiB, reset with a dictionary in about 18 µs without
  allocating. Its fast path, for a block asked to be fast, matches
  greedily, walking at most 4 candidates, stopping at a match of 16
  bytes, and recording the positions inside a match of at most 8 bytes:
  in 64 KiB blocks of JSON, about twice as fast for 7 to 12% more output.
- TypeScript, where WebAssembly runs, encodes and decodes with zlib-rs
  built to WebAssembly (`@openvandra/keywire/compress` carries it inline, about 50
  KiB of the entry's 82 KiB gzipped): level 2 for the fast path, level 4
  otherwise, about the ratios of keywire's encoder, two to four times as
  fast; its decoder about five times as fast as the JS one. It writes
  other bytes than keywire's encoder, valid as any; its decoder refuses
  what Decoding refuses, a DEFLATE block at a time. Where WebAssembly is
  missing, or the page's Content-Security-Policy refuses to compile it
  (`'wasm-unsafe-eval'`), keywire's own JS encoder and decoder work
  instead; it finds which once, as first needed.
- Both make a deflate block of 32 KiB or more with the fast path when its
  credit was there at once (a block that large is a burst's or a large
  write's, and credit at once means the link keeps up with the encoder),
  and at full strength when it waited for credit, the link then being
  what limits the transfer.
- Each side bounds the memory its compressing streams hold on one
  connection (`Limits.CompressionMemory`, `limits.compressionMemory`,
  default **4 MiB**, about 20 of keywire's encoders, 13 of the
  WebAssembly engine's at about 300 KiB each). A stream that needs an encoder
  when none is free takes one from the stream that wrote longest ago,
  which keeps its 32 KiB context; past that, contexts go too, the least
  recently used first. Only when the bound cannot hold one encoder do
  blocks go plain. The bound is per connection; a bound for the whole
  device is the application's.
- A stream that has not written for `Limits.CompressionIdle`
  (`limits.compressionIdleMs`, default **1 s**) gives its encoder up and
  keeps its 32 KiB context, so a stream between bursts holds 32 KiB; it
  takes an encoder up again from that context as it next writes, once a
  burst rather than once a message.
- The same bound counts the writes a stream gathers for its next block,
  while it holds any: in Go the queue's two 64 KiB buffers and the block
  being made (about 193 KiB), in TypeScript the 64 KiB stage. A Go queue
  that holds the connection's helper encoder counts it besides, with its
  buffers twice as large and the second block (about 384 KiB). A stream
  takes that room only where it is free with room for an encoder besides,
  never in place of an encoder or a context; without it, each write is
  encoded at once, a block of its own, as by a sender that gathers
  nothing. None is held between bursts.
- Outside the bound, a Go write encoded by its caller holds the block it
  makes (at most 66 KiB) while making it and handing it to the
  connection, never while it waits for credit: at most one per stream, so
  at most `Limits.MaxStreams` (256) times 66 KiB per connection, in
  practice one per goroutine encoding at that moment. Data waiting for
  credit is the caller's in Go, and bounded by `limits.writeQueue` in
  TypeScript.
- The WebAssembly engine's memory never shrinks, so TypeScript keeps
  its encoders and decoders in pools of at most 16 and 64, shared by all
  connections, taken and given back with their streams; past them, a
  stream uses the JS engine. The module holds at most about 10 MiB so
  (16 encoders of about 294 KiB, 64 decoders of about 76 KiB, 0.3 MiB of
  its own), within the 16 MiB it declares as its maximum. A decoder
  counts about 80 KiB in the connection's bound, instead of the 32 KiB
  context of the JS one.
- A receiver holds, per stream direction, the 32 KiB context from its
  first deflate block to the end of the stream; while it reads a block,
  the block's body (at most 66 KiB); and while the application has not
  read a block's data, that data (at most 64 KiB). Both implementations
  count this in the same bound as what they send (TypeScript hands each
  block's data to the application, and counts the context and body),
  taking other streams' encoders and contexts if they must; where even
  that leaves no room for the next deflate block, the receiver refuses
  the stream (Errors). It stops counting a direction's state as soon as
  no block can come: the stream reset either way, closed by the
  application, the connection gone, or the peer's end received with all
  it sent taken, whether or not the application reads to the end.

## Test vectors

`testdata/vectors/compress/blocks.json`: block sequences with the data
each decodes to, and sequences refused, each with the step that fails.
`testdata/vectors/compress/encode.json` (informative): the blocks
keywire's encoder writes for given messages, Go's and TypeScript's JS
one alike; another encoder is free to write others. The WebAssembly
engine does, and is checked instead by round trips through both
engines' decoders and through Go's, and by decoding every input of the
differential test as Go does.
Cross-implementation tests compress in each implementation and decode in
the other, on connections where either side, or both, states no features.
