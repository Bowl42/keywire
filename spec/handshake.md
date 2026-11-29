# Handshakes

<!-- Source: go/internal/noise/noise.go, go/handshake.go, go/pair_handshake.go, go/pair_wait.go, go/pair_request.go, go/pair_code.go, go/guest_handshake.go, go/relay_handshake.go, go/network.go (DefaultLimits) -->

## Cipher suite and Noise rules

All handshakes use Noise with DH `25519`, cipher `AESGCM`,
hash `SHA256`:

| Name | Use |
|---|---|
| `Noise_IK_25519_AESGCM_SHA256` | members, owners and guests connecting to a device |
| `Noise_XXpsk3_25519_AESGCM_SHA256` | pairing with an invite (PSK of 32 bytes, `psk` token after the third message's tokens) |
| `Noise_XX_25519_AESGCM_SHA256` | knocking, relay sessions |

- Every handshake and transport message is at most **65535** bytes; a longer
  one is an error.
- AESGCM nonces are the Noise standard: 4 zero bytes then the 64-bit
  big-endian counter. Transport messages use empty associated data.
- The **handshake hash** `h` (32 bytes) is the Noise `h` after the last
  handshake message; it is the channel binding used by pairing codes and
  invite redemption. The relay binding is `h` after the *second* XX message
  (relay.md).
- After the handshake, Noise `Split()` gives two ciphers: the first
  encrypts initiator to responder, the second responder to initiator.

## First message and patterns

A dialer's first path message is

```
version(1) = 0x01 | pattern(1) | Noise message 1
```

except at a relay, whose header also carries the Network:
`0x01 | 0x04 | network_id(32) | Noise message 1` (relay.md). Every later
handshake message is the bare Noise message, one per path message.

| Pattern | Noise | Purpose | PSK |
|---|---|---|---|
| `0x01` | IK | member or owner connects to a device | none |
| `0x02` | XXpsk3 | pairing with an invite | one open invite's secret (32 bytes; below) |
| `0x03` | XX | knock: pairing without an invite | none |
| `0x04` | XX | relay session (only to a relay URL) | none |
| `0x05` | IK | guest connects to a Node (guest.md) | none |

Pattern `0x04` is only for a relay session, on a path to a relay. A
responder MUST close without reply on any other version or pattern, and on
a pattern it does not serve at that endpoint.

A knock is authenticated only by the pairing code, which the person
approving it compares (below).

## Prologues

Device prologue (patterns 1, 2, 3, 5):

```
"keywire" | 0x00 | version(1)=0x01 | pattern(1) | network_id(32) | app_len(1) | app(app_len)
```

`app_len` is 1 to 64 (identity.md). For pattern 5 the `network_id` is the
Network being entered (the serving Node's), not the guest's.

Relay prologue (pattern 4 to a relay): the same without the application:

```
"keywire" | 0x00 | 0x01 | 0x04 | network_id(32)
```

A mismatch in any prologue byte makes the handshake fail, so devices of
another Network, version or application cannot connect.

## IK: members and owners (pattern 0x01)

The initiator knows the responder's static key (from an owner-add record,
an invite, or a token).

| Message | Direction | Payload |
|---|---|---|
| 1 | initiator to responder | empty, or a `Credentials` message |
| 2 | responder to initiator | empty, or a `HandshakeReply` |

The initiator sends `Credentials` whenever its roster has its own
admitting record and chain (roster.md), or it has features to state
(compression.md); `records` may then be empty. The responder decodes a
non-empty payload in every case, and refuses a malformed one. After
reading message 1, it:

1. if its roster admits the initiator's static key, accepts;
2. otherwise, if the payload is non-empty, decodes `Credentials` (at most
   **16** records, else refuse), applies them to its own roster as an
   ordinary merge (roster.md; records it rejects are ignored, a merge error
   refuses), and checks admission again;
3. refuses (closes without reply) if the key is still not admitted.

Message 2 carries no payload unless the initiator stated features and the
responder has features of its own, when it is a `HandshakeReply` stating
them (compression.md). An initiator that stated no features refuses any
payload in message 2; one that did refuses one that is not a
`HandshakeReply`. Beside the features, `Credentials.loopback` and
`HandshakeReply.loopback` carry each side's view of a loopback socket, by
the rules of compression.md (Loopback). Both sides then start the record layer (mux.md). The dialer of the handshake is the
mux *dialer* (odd stream ids).

## Pairing and knock (patterns 0x02, 0x03)

| Step | Direction | Content |
|---|---|---|
| 1 | dialer | header + XX message 1, payload empty (responder refuses otherwise) |
| 2 | responder | XX message 2, payload empty; the dialer refuses any other |
| 3 | dialer | XX message 3, payload `PairRequest` |
| wait | dialer | an empty path message every `PairIdle / 3` = **5 s** |
| ack | responder | one Noise *transport* message: `PairAccepted`, encrypted with the responder's sending cipher (nonce 0) |
| done | dialer | one plaintext path message of the single byte `0x01` |

After step 2 the dialer MUST check that the responder's static key is the
one it expected (from the invite, or for a knock from wherever the
application learned it) and abort otherwise. With an invite, the dialer
proves the PSK only in message 3.

After step 3 both sides show the **pairing code** of `h`. The responder then
waits for the application's decision (a person comparing codes, or the
application at once):

- The wait lasts at most `PairTimeout` = **2 min**.
- The responder ends it if the dialer's path closes, if **15 s**
  (`PairIdle`) pass without a path message from the dialer, or if the dialer
  sends any message other than an empty one, or `0x01` before the ack.
- On refusal the responder closes the path without an ack.

On acceptance the responder signs a grant (below), sends the ack carrying
`PairAccepted.credentials`: the new record and its chain to the genesis
owner, 1 to **16** records; and `PairAccepted.features`, its features, only
when `PairRequest.features` stated the dialer's (compression.md). The dialer refuses the ack, and closes the
path, unless every record is accepted into an empty roster of the Network
and that roster admits the dialer's key as a member (an owner when it paired
as a Node), with the signing key it stated as the member's signing key
(roster.md, Admission), or none if it stated none. The dialer stops its keepalives, keeps the records as its first roster records
and credentials, sends `0x01`, and both sides start the record layer. The
responder reads the dialer's messages until `0x01`. The responder's sending
cipher continues at nonce 1; the dialer's starts at nonce 0.

### PairRequest rules

The responder refuses unless:

- `name` is a valid record name (identity.md);
- `kind = DEVICE`: `signing_key` empty, or a valid 32-byte signing key
  (identity.md) the device will sign statements with (roster.md,
  Statements);
- `kind = NODE`: `signing_key` a valid 32-byte signing key;
- `signing_proof` is present exactly when `signing_key` is, is 64 bytes,
  and is a valid signature by `signing_key` (identity.md) over

  ```
  "<domain> signing key v1" | 0x00 | binding(32) | noise_key(32)
  ```

  where `binding` is the handshake hash after the *second* XX message (the
  one the dialer holds when it writes message 3; with an invite, that of
  the matching state, which is the same for every candidate since the PSK
  is mixed only after it), and `noise_key` the dialer's static key, read
  from message 3;
- `data` is at most **1024** bytes.

The proof shows that the dialer holds the private key it states, for this
handshake and this Noise key only: a device cannot have a Node bind
another device's public signing key to itself, which would put that key in
conflict (roster.md) or, for a Node, take over that owner's grant. It
cannot be replayed into another handshake, whose binding differs. A
`signing_proof` with no `signing_key`, or a key with none, is refused like
any other bad request.

*Informative:* in Go, `Network.Pair` signs the proof with `Config.Signer`
and returns an error, before dialing, when `req.SigningKey` is set and is
not `Config.Signer.Public()`; nodekit's `Join` states the identity's key,
and `JoinMember` states it when `JoinOptions.Signing` is set. In
TypeScript, `PairOptions.signer` states `signer.publicKey` and signs the
proof; without it, a device states none and its member record has no
`subject_signing_key`.

`data` is the application's: keywire bounds it and hands it to the
application deciding the pairing, which gives it its meaning (a password,
say). It is not copied into any record: the application that wants a
member record to say something of the device sets its `meta` itself.

### Grants

| Kind | Record signed by the responder |
|---|---|
| DEVICE | member: `subject_noise_key` = dialer's static key, `name`, `subject_signing_key` = `signing_key` if stated (else absent); `expires_ms`, `temporary` and `meta` as the application decides |
| NODE | owner-add: dialer's static key, `signing_key`, `name`, a fresh random NodeID; no `meta` (the joining Node states its own in its node record) |

The responder MUST hold a signing key to accept either pattern. It copies
a stated key as it is: an application that does not want the device to
sign statements refuses the pairing; it cannot grant it without the key.
*Informative:* in Go, `Config.Approve` decides and returns the terms, and
sees the key as `Pairing.Request.SigningKey`; a member it gives no expiry
lasts **30 days**.

Tests: a device stating a key with its proof granted a member record
carrying it, in Go and TypeScript, directly and through a relay; one
stating none granted a member record without a signing key; a proof
missing, a proof without a key, a proof of 63 bytes, a proof by another
key, over another binding (replayed from another handshake) or over
another Noise key, each refused; the same for a Node; the dialer refusing
an ack whose member record lacks its key or carries another;
`Network.Pair` refusing a `req.SigningKey` that is not its Signer's.

### Pairing code

```
code = BE_uint32(SHA-256("keywire pairing code v1" | 0x00 | h)[0..4]) mod 1000000
```

shown as six decimal digits, zero-padded. Both sides show it; a person
confirms they match (for a knock, types the dialer's code at the Node).
Vector: `testdata/vectors/pairing/codes.json`.

### Where each pairing pattern is taken

| Pattern | Direct path | Through a relay (relay.md) |
|---|---|---|
| `0x02` invite | when at least one invite is open | Node service 4 |
| `0x03` knock | only on an endpoint the application designates for knocks | Node service 5, only if the Node takes knocks through relays |

A Node takes knocks only where its application chose to, apart for direct
paths and relays. Invite secrets are generated and carried (for example in a link
or QR code) by the application; their encoding is not part of the protocol.

### Open invites

<!-- Source: go/pair_handshake.go, go/network.go (Config.Invites), go/nodekit/invites.go -->

A Node may hold up to **8** open invites at once (`MaxInvites`), each an
**ID** of 16 bytes and a **secret** of 32 bytes, both drawn uniformly at
random by the application (in Go, `Config.Invites func() []Invite`; nodekit
draws both). The ID never leaves the Node: it names the invite to the
application only, so that it can tell one kind of invite from another (a
person's invite, a hand-over to another device) and spend each on its own.
A fixed 16-byte array needs no grammar, compares in constant time and
cannot grow.

A list with more than 8 invites, two equal IDs, two equal secrets, or a
zero ID (the ID a knock reports) is refused whole: the responder takes no
invite pairing until the next list is valid: a bad list read at message
1 closes that path without reply. (In Go, `New` refuses `Invites` set
without `Approve`.)

Because XXpsk3 mixes the PSK only at the `psk` token after message 3's
tokens, messages 1 and 2 do not depend on which secret the dialer holds.
Handshake states (flynn/noise in Go, the TypeScript one) cannot be safely
cloned, so a responder isolates its tries by **replay**:

1. It reads the list **once**, when message 1 arrives, and checks its
   length before copying or validating any entry. Later changes do not
   touch this handshake; `Approve` decides whether the invite still holds.
   An empty or invalid list closes the path without reply and sends
   nothing.
2. It draws one responder ephemeral key and runs a first XXpsk3 state
   (with any candidate's PSK) through message 1 and message 2, sending that
   message 2.
3. On message 3 it prepares exactly **8** candidates in one pass: the
   open invites in list order, then fresh random secrets for the rest,
   drawn the same way. For each it builds a new XXpsk3 state from scratch,
   reads the original message 1, writes message 2 with the same ephemeral
   key, checks that this message 2 equals the one sent (a mismatch is an
   internal error that closes the path), and reads message 3. It does all
   8, does not stop at a match, and parses no payload during the tries.
   The work per handshake is fixed; this hides neither more nor less than
   that the candidate count is constant.
4. A try that read message 3 is a match only if it is an open invite's
   slot; a padding slot never matches. With no match the path closes
   without reply. Otherwise the responder keeps the matching state, whose
   hash and transport keys continue as in the one-secret case, then parses
   the `PairRequest` and asks `Approve`. Two real slots cannot both match:
   secrets are distinct, and a wrong PSK fails message 3's tag.

`Pairing.Invite` gives `Approve` the matched invite's ID (zero for a
knock). A pairing forwarded by a relay (Node service 4, relay.md) is
taken the same way. The dialer holds one secret and proves it in
message 3.

*Informative:* nodekit's `Invites` keeps up to 8 one-time invites:

- `Open(ttl)` takes a TTL from **1 s** to its `MaxTTL` field (else an
  error): **24 h** if zero, and a `MaxTTL` outside 1 s to **30 days** is
  an error too. It
  reclaims expired invites first, refuses when 8 are still open, and
  returns a new (ID, secret, expiry); a failing random source is an error,
  and nothing is opened.
- `Use(id)` spends an open, unexpired invite atomically: only its first
  caller gets true. `Close(id)` withdraws one.
- `List` returns copies of the open, unexpired invites for
  `Config.Invites`.
- All are safe to call concurrently.

An `Approve` that answers at once (a hand-over: `Approval{Allow: true,
Temporary: true}`) MUST call `Use(Pairing.Invite)` and deny when it
returns false, so that two simultaneous handshakes with one invite admit
one device.

There is no single-secret form: one open invite is a list of one.

Tests: one invite open; 8 open, each position matched and reported
by its ID, with Go↔TS vectors (fixed keys and ephemerals,
`testdata/vectors/pairing/invites.json`) for every position and the matching state's hash and transport keys equal to a
one-secret handshake's; a failed try leaving later ones unaffected;
padding never matching; a wrong secret with 1 and 8 open closes without
reply; with none open nothing is sent; message 2 identical bytes for 1
and 8 open; the list changing between messages 1 and 3 changes nothing;
9 entries, a duplicate ID or secret, or a zero ID refused; the same
through a relay. `Invites`: TTL bounds, `MaxTTL` taken and bounded, expired reclaimed before the cap,
`List` copies, concurrent Open/Use/Close under `-race`, random source
failure, `Use` once only, two simultaneous handshakes on one invite with
an auto-approving `Approve` admitting one.

## Guest IK (pattern 0x05)

IK with the guest prologue. Message 1 carries a `GuestHello`; message 2 a
`GuestReply`. Admission is in guest.md. A responder that refuses for any
reason other than an ended share closes without reply; for an ended share it
sends message 2 with `share_ended = true` and closes.

## Relay XX (pattern 0x04 at a relay)

| Message | Direction | Payload |
|---|---|---|
| 1 | device | empty (relay refuses otherwise) |
| 2 | relay | `RelayWelcome` |
| 3 | device | `RelayHello` |

No reply follows message 3: an admitted session goes straight to the record
layer, a refused one is closed. See relay.md.

## Responder limits

<!-- Source: go/network.go (DefaultLimits, serve) -->

| Limit | Value | Effect |
|---|---|---|
| `HandshakeTimeout` | 10 s | from upgrade to established (pairing waits are under `PairTimeout`) |
| `PendingHandshakes` | 64 | WebSocket requests beyond it get HTTP 503 `busy` before the upgrade |
| `GuestHandshakes` | 16 | further guest handshakes are refused |
| `PairTimeout` | 2 min | longest pairing wait |
| `PairIdle` | 15 s | dialer silence that ends a pairing wait |
