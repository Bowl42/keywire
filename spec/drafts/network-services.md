# Draft: network services

Status: **draft for review**. Implemented so far: service records and their
sync (2.1, 2.2, 2.5's `service_digests`), relay registration and dialing
(2.3), now part of roster.md and relay.md, which rule where they differ. The
bounds of 2.5 and feature bit 3 are not in use, so services sign nothing
that reaches a peer by sync yet. The numbers marked *proposed* have not been
measured, and for the rest the documents beside this directory still
describe the protocol in use. Vectors for the encodings
below are in `testdata/vectors/draft/network-services.json`.

## 1. Why

keywire grew as one application per Network. Three things follow from it
that a Network carrying many applications cannot live with:

1. Every handshake binds an application identifier (handshake.md,
   Prologues), so two applications of one Network cannot connect, nor sync
   the roster they share.
2. Only an owner can be dialed or register at a relay, and an owner may
   also sign membership. Every process that serves anything therefore holds
   the keys to the whole Network, and there can be 32 of them ever.
3. An extension is one byte, claimed by whoever took it first.

This draft makes the Network unaware of applications, separates **serving**
from **administering**, names services by application, and lets relays that
know each other carry sessions to one another.

| Layer | Answers | Knows of applications |
|---|---|---|
| 1 path | how bytes reach the peer | no |
| 2 secure channel | who holds the other key, unread by others | no |
| 3 membership | whether that key is in the Network, or a guest | carries a signed label, gives it no meaning |
| 4 service | which application's service a stream is for | the name only |

What a peer may do inside an application is the application's decision.
**Being in a Network authorizes nothing by itself.**

## 2. Roles

| Role | Signs membership | Dialed, registers at relays | In the roster by |
|---|---|---|---|
| owner | yes | yes | owner-add (unchanged) |
| **service** (new) | **no** | yes | service record |
| member | no | through a forward | member record |
| guest | no | no | never |

Existing owners stay owners and existing devices do not pair again.

An implementation lists services apart from owners. Its call that lists
owners MUST NOT return them, and a peer's role says which it is: programs
written before this draft take whoever that call returns for their own.

### 2.1 Service record (roster kind 8)

Signed by an active owner. Two fields join `RecordPayload`:

- `app` (13), length-delimited: an application name, 1 to 64 bytes of
  `a-z`, `0-9`, `.`, `-`, `_` (identity.md, Application identifier).
- `relay_ids` (14), repeated, at most 2: the relay ids (section 6.1) of the
  entries of `relays`, in the same order and number.

| kind | seq | noise | signing | expires | name | endpoints | node_id | relays | meta | temporary | pinned | app | relay_ids |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 member | R | R | O | R | R | - | - | - | O | O | - | O | - |
| 5 node | R | - | - | - | R | O | - | O | O | - | - | - | O |
| 8 service | R | R | R | R | R | - | R | - | O | - | - | R | - |

The other kinds forbid both. The canonical rules of roster.md hold:
ascending fields, minimal varints, no defaults. A bad `app` is code `app`;
a `relay_ids` entry not 32 bytes, or a count other than that of `relays`,
is `relay_id`.

- `app` says which application holds the key, **as the owner that signed it
  decided**. It is not what the device claims. A record without `app`
  names no application, and a device it admits is never treated as one.
- `expires_ms` is at most `seq` + **45 days**. Any owner may renew it. It
  outlasts a member's because a service is lost to every device when no
  owner is there to renew it. A record is kept for 52 days from its `seq`,
  lapsed or not, so that it goes only once every lower one has lapsed. That
  stays below the 60 days of a revoke: a longer life would let a revoked
  key back in from a Node that was away.
- One Noise key holds one role. Where records give several, owner wins over
  service, and service over member.

### 2.2 What a service's signing key may sign

A service signs exactly these, and a reader MUST refuse everything else:

1. a **node record** (kind 5) of itself: its name, endpoints, relays, meta;
2. **tokens** naming its own `node_id` (section 5.3);
3. **statements** (section 5.2).

Any other record kind signed by a key that is not an ever-owner fails
`not_owner`, as now. In particular a service cannot add, renew, revoke or
remove anyone, name the Network, or re-sign itself. A service's node record
counts only while the service is admitted, and never makes its signer an
ever-owner.

Of the service records of one signing key that active owners signed, the
highest counts, by `seq`, then record id, as an owner-add does and not by
expiry as a member does: a service whose Noise key is replaced keeps its
signing key and NodeID, and the old Noise key is admitted no more. If the
record that counts names a revoked key, no lower one takes its place. Of two
services with one Noise key, the one with the higher record holds it. A
signing key that is also an ever-owner's stands for no service.

A NodeID held by two Nodes, owner or service, is in conflict: an owner keeps
it against a service, since a service must not be able to displace an owner;
between two services neither is admitted. A service whose key is revoked
holds no NodeID, and one that lapsed holds its own until its record is
dropped. While a service has a node record, the name and meta there replace
those of its service record.

A service is admitted while its record is unexpired (with the roster's
5-minute grace for connections, none for relays, tokens and statements),
its key is not revoked and its signer is an active owner. Owner removal
re-signs the services whose counting record the removed owner signed, those
not admitted too, each with a `seq` above those the other owners signed for
that service (roster.md, Signing new records). An owner that replaces a
Noise key because it was lost revokes the old one too.

### 2.3 Relay registration and dialing

- A relay registers a service under (NetworkID, NodeID) as it does an
  owner, from credentials that end in its service record. Its session ends
  at that record's `expires_ms`. A newer session replaces an older one if
  it has the same Noise key, or the same signing key by a higher service
  record. An owner's session replaces a service's under the same NodeID, and
  never the reverse. The relay's own services (discovery) stay with owners.
- Devices dial services **on demand**, not all of them. A service keeps
  connections to at least two owners where there are two, which is how
  revocations reach it. Owners keep connections to each other as now.

### 2.4 What a service asks of an owner

Only owners sign member and service records, and both lapse. On service
**13** of its connection to an owner, a service asks one thing a stream:

```
0x01 | count(1) | key(32 * count)     renew these Noise keys, 1 to 64
0x02 | ttl_s(4)                       open a pairing invite, 1 to 3600 s
```

The answer to `0x01` is `count` bytes, 0 for a key that is good for a while
yet or was renewed, 1 for one refused. The answer to `0x02` is
`status(1) | invite`, the invite empty unless status is 0.

- The owner takes the application from the asker's **own service record**,
  never from the request. It resets a stream of anyone but a service.
- It renews the asker itself, and a member that is admitted, not temporary,
  and whose record has that same `app`. Any other key is refused, one it
  does not know like one of another application. A renewal copies the
  record: name, meta, signing key and `app` are not the service's to change.
- A device that pairs by the invite is a member with that `app`, written by
  the owner. The owner lets it in by the policy it has now, a person
  included; opening the invite admits no one.
- Both are off until the owner's application allows them, for each
  application by name. Bounds: one request in progress and **60** a minute
  for each service, **8** open invites for each application, 5 s to read a
  request.

A service cannot ask for a removal: it stops serving a device by its own
table. So one that is taken over can keep its application's own devices in
the Network, and invite more only as far as the owner's policy lets them in.

### 2.5 Bounds (*proposed*, to be measured before they are fixed)

| Bound | Now | Draft |
|---|---|---|
| Owners, ever | 32 | 32 |
| Services | 256 | 1024 |
| Service records and the node records services sign | 1024 | 4096 |
| Members | 256 | 1024 |
| Revokes | 512 | 4096 |
| Records | 2048 | 8192 |
| Roster size | 3 MiB | 12 MiB |

**Before feature bit 3 is stated by any device**, the bound of records must
fit the bounds of what they are of. At the bound every new record is
refused, a revoke and an owner's removal included. What services take is
bounded apart, at half the records: 256 services with their node records and
the records of three owners. That holds now, whatever one owner's key signs
for services. What members take is not bounded apart: expired member records,
kept 7 days, and those several owners signed count toward the records alone,
so one stolen owner's key can still fill the roster with them and hold off a
revoke. Its own removal drops the members it signed itself, but does not
always fit either:

- *Records its removal keeps.* The key adds an owner, and that one's key
  fills the roster with expired member records. The removal signs an
  owner-remove and the owner-add of the owner added, and drops too little.
  Removing that owner first makes the room.
- *Records nothing drops.* An owner-remove never expires, is kept once its
  signer is removed, and has no bound of its own. The key signs one for each
  of some 2000 made-up signing keys, and from then on no revoke, removal or
  retirement fits. There is no way round it: the Network is lost.

A third way is closed. Members and services that are not admitted, kept out
by a NodeID, a Noise key or a higher record of another, come out as that
record is dropped or its owner removed. Were only those admitted counted, a
key could sign more than 256 so hidden, and the roster would pass the limit
on its own: from then on no merge fits, and in the case of an owner's own
NodeID, or of expired records over another owner's, its removal is what does
it. So they are counted as they are signed (roster.md, Counting members and
services). Raising the bounds keeps that count, and a test for each of these
ways: at the limit and one past it, just before, as and just after the record
in the way is dropped, it revokes a key, removes the owner, retires the
genesis owner where it is that one, and opens the stored roster.

Bounding members apart could refuse a roster stored today, so it comes with
the raised bounds. So do a bound on owner-removes that name a key never an
owner, and room kept for revokes and for removals of owners. They cannot
just be dropped, as the owner-add they answer may come later. A test fills a
roster to each bound with one owner's key, and in both of these ways, up to
the last record, and then revokes a key and removes that owner.

A roster summary lists at most 32 signers, which stays: records signed by
owners are summarised as now. Node records signed by services are
summarised apart, in `RosterSummary.service_digests` (2): absent if there are
none, else 2048 bytes, 64 SHA-256 digests, the `i`th over the ascending
record ids of the records whose signer's first byte is `i` modulo 64, zero if
it has none. A side sends the records of the buckets that differ. Readers of
a summary refuse unknown fields, so the field is sent only on a connection
that agreed feature bit 3 (section 3), and refused on any other: without it
the roster, revokes included, goes on being synced as now.

## 3. Handshakes without an application

New patterns, each the Noise pattern of its old counterpart:

| Purpose | Legacy pattern | New pattern |
|---|---|---|
| member, service or owner connects | `0x01` | `0x11` |
| pairing with an invite | `0x02` | `0x12` |
| knock | `0x03` | `0x13` |
| guest | `0x05` | `0x15` |

Their prologue is that of a relay session, with no application:

```
"keywire" | 0x00 | 0x01 | pattern(1) | network_id(32)
```

Payloads and later messages are unchanged but for the fields below. Pattern
`0x04` is unchanged.

**Feature bit 3** (value 8), *named services*: the side reads the stream
header of section 4 and the new patterns. It is stated where features are
now (compression.md), in legacy and new handshakes alike. A new handshake
MUST state it on both sides, or it is refused.

## 4. Named services

On a connection whose two sides both stated bit 3, an application's stream
starts with

```
0x0a | encoding(1) | app_len(1) | app(app_len) | service(1) | data
```

- Core service **10** is *application service*. `encoding` is the byte of
  compression.md, present whether or not bit 0 was agreed (0 then).
  Compression, if any, starts at `data`: the header is never compressed.
- `service` is 0 to 255 and private to the application: two applications
  may both use 16.
- The whole header MUST arrive within **5 s** of OPEN. At most 68 bytes are
  buffered for it.
- A stream is reset with code 1 when `app_len` is 0 or above 64, a byte of
  `app` is outside its set, no such application or service is served, or
  the peer may not use it. The four are not told apart: a peer must not
  learn which applications run here by asking.
- On such a connection, streams of service **0** and **16 to 255** are
  reset with code 1. There is no way to reach an application without
  naming it.

A device declares the applications it serves when it starts. An
application's handler is given the peer's key, role and the `app` of its
record, and nothing for `app` when the record has none.

## 5. One application must not be fed another's streams or signatures

With `app` gone from the prologue, no handshake keeps applications apart.
What each thing the prologue used to protect relies on now:

| Used elsewhere | What stops it |
|---|---|
| A stream opened for application X reaching Y | the header names X inside the authenticated channel; Y's handlers are only in Y's table; unnamed streams are refused (section 4) |
| Y passing on to Z what X sent it | Z sees Y's key and `app`, never X's. Whoever forwards is answered as itself |
| A guest's share of X used on Y, one process serving both | the token names X, and keywire refuses the guest every stream of another application (5.3) |
| An invite of X redeemed for Y | the invite token names X; the share it yields must name the same |
| A pairing invite of X letting a device in as Y | the inviter keeps the application with the invite, and the owner writes **that** into the record, never what the device says |
| A statement for X taken by Y | it is signed over X, and a verifier names the application it expects (5.2) |
| A signing key proof, pairing code or invite signature replayed | each covers a handshake hash, which no two handshakes share |
| A device claiming to be another application | authorize by the signed `app` of its record, never by a name in a request, in `meta` or in the stream header |

The stream header says which application a stream is **for**. It says
nothing of who opened it.

**One application, one key.** Two applications MUST NOT share a Noise or
signing key. They would be one device to every peer, and `app` could be
true of only one.

### 5.1 Signature strings

| Use | Bytes signed |
|---|---|
| Statement, version 2 | `"<domain> statement v2" \| 0x00 \| 0x02 \| network_id(32) \| app_len(1) \| app \| purpose_len(1) \| purpose \| data` |
| Token, version 2 | `"<domain> token v2" \| 0x00 \| 0x02 \| network_id(32) \| payload`, `app` being in the payload |

The label and the version byte both change, so no version 1 signature is
valid as version 2, nor the reverse.

### 5.2 Statements, version 2

```
0x02 | signer(32) | signature(64) | app_len(1) | app | purpose_len(1) | purpose | data
```

At most 1186 + 65 bytes. The checks of roster.md hold in order, with
`app` (code `app`) checked, and compared with the one the verifier
expects, just before `purpose`. A verifier MUST pass the application it
expects. The result carries the signer's `app` from its record: the
application a statement is *for* and the one that *signed* it may differ,
and the caller decides whether they may.

A version 1 statement names no application. A verifier takes one only where
its caller asks for version 1 by name, for records signed before the
change. It is never tried as a fallback when version 2 fails.

### 5.3 Tokens, version 2

`TokenPayload` gains `app` (9), required, and `domain` (10), required, at
the bounds of identity.md. A token's signer is an admitted owner or service
whose NodeID is the token's; `chain` then ends in its service record, which
must be unexpired with no grace. A guest connection carries the token's
`app`: the Node serves it streams of that application alone, and opens it
no other.

## 6. Relays that know each other

A relay may carry a device to another relay. It is **off by default**, and
each relay decides on its own.

```
device -- relay A == link == relay B == link == relay C -- Node
   |___________ relay session with C, unchanged ___|          |
   |___________ end-to-end connection ________________________|
```

A tunnel is only a path. Inside it the device runs the relay handshake of
relay.md with C, which admits or refuses it by the rules it has now. A and B
neither see credentials nor vouch for anyone. A relay's admission says
nothing of the Network's, nor the Network's of an application's.

### 6.1 Relay identity

A relay that links has a lasting Noise key and an Ed25519 signing key. Its
**relay id** is the signing key. Node records and tokens name a relay by URL
and id. A device that knows the id checks, before sending its hello, that
the relay's Noise key is the one in a **relay card**:

```
0x01 | relay_id(32) | signature(64) | noise_key(32) | expires_ms(8)
signature over "keywire relay card v1" | 0x00 | noise_key(32) | expires_ms(8)
```

The card is `RelayWelcome.card` (1). A card lasts at most 30 days. A
device that knows no id goes on as now, trusting the relay for nothing.

### 6.2 Links

A link is configured **on both sides**: the other's id, Noise key, URL if it
is dialed, and bounds. It is a WebSocket to `<base>/link` and an IK
handshake, pattern `0x06`, prologue `"keywire" | 0x00 | 0x01 | 0x06`. The
responder closes without reply unless the dialer's key is in its list. A
relay dials configured URLs only, **never one a device or a peer gave it**.

### 6.3 Permits and routes

C decides whether B may show it to others by giving B a **permit**; B
decides which of those it shows, and to whom. Both default to no.

```
0x01 | relay_id(32) | signature(64) | seq(8) | expires_ms(8) | via(32) | hops(1) | count(1) | audience(32 * count)
signature over "keywire relay permit v1" | 0x00 | the bytes after signature
```

- `via` is B. `hops`, 1 to **3**, is how many relays past B may learn of C:
  1 is B's own peers. `count` 0 is any of them; otherwise the origin relay
  must be one of the 1 to 32 in `audience`, ascending, none repeated.
- `expires_ms` is at most **24 h** ahead, 1 h by default. C renews it on
  the link. To withdraw it, C sends an empty permit list on the link: B
  drops the route, tells its peers and ends the tunnels at once. A B that
  does not is bounded by `expires_ms`, and by C closing the link.
- On service **12** of a link a relay sends its whole list of routes, at
  most **256**: each the permit, C's card and the path of ids from C to the
  sender. A later list replaces the earlier. A route whose path already
  holds the reader, or is longer than the permit's `hops` + 1, is dropped.

### 6.4 Tunnels

On service **11** a device, or a relay on a link, writes

```
target(32) | left(1) | count(1) | path(32 * count)
```

A device sends `left` = 0 and `count` = 0. Its relay sets `path` to its own
id and `left` to how many relays may still stand between it and the target:
0 for a direct peer, at most 2. A relay reading a tunnel from a link checks,
in order:

1. the path has 1 to 3 entries, none repeated, none its own id, and its last
   is the relay at the other end of the link;
2. if it is the target: a path of one entry needs only the link. A longer
   one needs an unexpired permit it gave to the last entry, whose `hops` is
   at least the entries before that one, and whose audience is empty or
   holds the first entry, the origin;
3. if it is not: `left` is above 0, and it shows this target to that peer by
   a route whose permit passes the same test on the path **as it will reach
   the target**: the path read, its own id, then the relays the route still
   goes through.

Then it lowers `left`, adds its id and passes the request on. Statuses are
those of `ForwardStatus`. A refusal and an unknown target are both
`UNREACHABLE`.

A relay session that arrived through a tunnel may not open another: its path
would begin anew, past what the permits on the first one bound.

After OK the stream carries framed messages (paths.md), the first of a relay
session with the target. Only a member, service or owner admitted by relay A
may open a tunnel, not a guest or a pairing session. Bounds, each its own:
tunnels per device session (**4**), per link (**64**), in all (**256**), and
bytes per link per minute, set by the operator.

### 6.5 What each party learns, and what this cannot stop

| Party | Learns |
|---|---|
| A | the device, that it goes to C, how much |
| B | that A sends something to C, how much, and the NetworkID; not the device |
| C | what any relay session tells it; not the device's address |

None sees end-to-end content. The first message of the relay handshake names
its Network in the clear, so A and B learn the NetworkID of each tunnel,
which on a socket only TLS and the relay itself see (section 10, 5).

A permit binds honest relays. B can always claim a tunnel it carries is its
own, and C cannot tell. C bounds the harm by its limits on B, and lets no
one in that it would not let in directly.

## 7. Domains belong to Networks

A Network's signature domain (identity.md) stops being an application's
choice. New Networks use `keywire`. A Network made with another keeps it,
as its NetworkID is computed from it.

A device learns a foreign Network's domain from the message that names the
Network: `GuestHello.domain` (5), `RelayHello.domain` (7) and
`TokenPayload.domain` (10). This is safe **only** because the verifier
already trusts the NetworkID, and that commits to the domain:

```
NetworkID = SHA-256("<domain> network v1" | 0x00 | genesis_signing_key(32))
```

A verifier MUST build the fresh roster with the stated domain and require
its genesis key to hash to the NetworkID under that same domain. A false
domain fails there. A domain holds no space and no NUL and the key is 32
bytes, so no two pairs of domain and key give one input. An absent field
means the domain the verifier is configured with, for older peers.

## 8. Old and new side by side

### 8.1 What must not happen

An attacker on the path, a relay included, can drop and delay messages. It
must not thereby choose the weaker of two protocols for two devices that
both have the stronger one. The usual mistake is the retry: *the new
handshake failed, so try the old one*. Any failure can be caused.

### 8.2 Rules for the dialer

A dialer keeps, per peer key, whether the peer **reads** bit 3: unknown, yes
or no.

1. The device has no `LegacyApp` (8.3): use the new pattern. Every device of
   a Network made after this change, and every device in phase 3, is here.
2. The peer has a service record, the token or invite that names it is
   version 2, or what is kept is `yes`: use the new pattern.
3. Otherwise (`unknown` or `no`): use the legacy pattern, stating bit 3.
4. **A failure of any kind never changes the pattern.** A handshake that is
   refused, times out or fails to decrypt is retried with the same pattern.

So the legacy pattern is used only where nothing authenticated says the peer
has the new one, and nothing an attacker does moves a device from new to
legacy.

What is kept changes only on the peer's own authenticated word: a completed
handshake with that key, stating bit 3 (`yes`) or not (`no`).

- *Completed*, for a responder, means it has decrypted a **transport**
  message from the dialer. The first message of IK can be replayed by
  anyone who recorded it, and would otherwise let an attacker set an old
  `no`.
- `yes` to `no` happens when a peer really went back to an old version,
  which only its key can show, by dialing. A device that cannot dial and
  went back is reached again after a person clears what is kept; the
  library reports it rather than trying the legacy pattern by itself.
- It is stored with the roster, at most one entry per admitted key, and
  dropped with the key.

### 8.3 Why a legacy handshake loses nothing when both are new

Bit 3 travels encrypted and authenticated in the handshake, so no one can
strip it. Two new devices that meet by a legacy pattern agree on bit 3 and
use section 4 from the first stream; what differs is only that the legacy
prologue also binds an application. They note `yes` and use the new pattern
next time.

If bit 3 is **not** agreed, the connection is legacy:

- it belongs to the one application whose identifier its prologue bound,
  the device's configured `LegacyApp`; its streams of services 16 to 255
  and 0 go to that application alone, and no other is served on it;
- a responder with no `LegacyApp` refuses legacy patterns;
- a service (section 2) never accepts one, so it needs no `LegacyApp`.

### 8.4 Writing the new forms

Older versions refuse kind 8 (`kind`), fields 13 and 14 (`field_unknown`)
and version 2 tokens and statements. They fail closed: a device they cannot
read is one they do not admit. But a member record given field 13 would
lock a device out of every older Node, so what is **written** waits:

| Phase | Reads | Writes | Ends when |
|---|---|---|---|
| 1 | both | old forms only | every owner, relay and device is upgraded, as the operator confirms |
| 2 | both | new forms | no legacy connection has been seen for as long as the operator chooses |
| 3 | new only | new forms | - |

- Moving from one phase to the next is a setting on each owner, never
  automatic: a device that is switched off does not announce itself.
- Phase 2 cannot be undone once a kind 8 record is held: a stored roster
  that holds one does not open on an older version.
- In phase 2, an older device and a newer one never agree on the digest of
  an owner that signed a kind 8 record, so each exchange sends that owner's
  records again. It changes nothing and starts no further exchange, but its
  size grows with the number of services.

## 9. Tests a change must bring

- **Downgrade**: a path that drops, corrupts or delays each message of a new
  handshake, any number of times: no legacy first message is ever sent to a
  peer known to be new. A replayed old message 1 does not change what is
  kept.
- **Applications apart**: for each row of the table in section 5, the attack
  tried with two applications in one process and in two.
- **Authority**: each record kind signed by a service, refused; a service
  removing, revoking, renewing or displacing an owner, refused.
- **Domains**: a Network named with a false domain, refused by a Node, a
  guest and a relay.
- **Relays**: a loop, too many hops, an expired, withdrawn, altered or
  reassigned permit, an audience without the origin, an unlisted URL, a
  relay with the wrong key; each bound reached.
- **Interop**: Go against TypeScript, both directions, new against new, new
  against the last release; the last release against each phase.

## 10. Open questions

1. The bounds of 2.5, until measured.
2. Whether a relay keeps state for `yes` peers: it does not dial devices, so
   this draft gives it none.
3. Whether the byte bound of a link should also apply per origin relay.
4. How an operator learns that every device is upgraded. A list of keys seen
   without bit 3 is the least a library should offer.
5. Whether to hide the NetworkID from the relays a tunnel crosses. The device
   knows the target's Noise key from its card, so a handshake inside a tunnel
   could encrypt it, at the cost of one more pattern.
