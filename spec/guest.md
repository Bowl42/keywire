# Guests

A **guest** is let into one Node of a Network without being in its roster:
either a member device of *another* Network, or an **anonymous** device
known only by its Noise key (such as a browser). A guest is admitted, on
every connection, by a **token** that a Node of the serving Network signed.
What a token grants is opaque application data; keywire only carries it.

A guest is identified by its **grantee**:

| Guest | Grantee id (32 bytes) | anonymous |
|---|---|---|
| member of another Network | that Network's NetworkID | false |
| anonymous | its Noise static public key | true |

Two grantees are equal only if both the id and the flag match.

## Tokens

<!-- Source: go/internal/guest/token.go, go/token.go, go/token_sign.go, proto/keywire/v1/guest.proto -->

### Envelope

A token envelope has the roster envelope's layout:

```
version(1) = 0x01 | signer(32) | signature(64) | payload
```

- 98 to **8192** bytes.
- The signature is over
  `"<domain> token v1" | 0x00 | 0x01 | network_id(32) | payload`, where
  `network_id` is the signing Node's (serving) Network, verified as in
  identity.md.
- `payload` is a `TokenPayload`, kept byte for byte.

A token travels as a `Token` message: `envelope` and `chain`, the signer's
credentials (roster.md), 1 to **16** records of at most 1536 bytes each. An
encoded `Token` is at most **32904** bytes
(`8192 + 16 * (1536 + 8) + 8`).

### Canonical payload

A reader rejects the payload unless:

- tags are minimal, field numbers 1 to 8, strictly ascending (no field
  repeats);
- `kind` (1), `expires_ms` (3), `anonymous` (8) are varints: minimal,
  non-zero, at most `2^63 - 1`; `kind` is 1 or 2; `anonymous` is 1;
- every other field is length-delimited with a minimal length prefix and is
  non-empty;
- `node_id` and `share_id` are 16 bytes; `grant` is 1 to **4096** bytes;
- per kind:

| kind | node_id | expires_ms | invite_key | share_id | grantee | grant | anonymous |
|---|---|---|---|---|---|---|---|
| 1 invite | R | R | R (valid signing key) | R | - | R | - |
| 2 share | R | O | - | R | R (32 bytes) | R | O |

`expires_ms` absent on a share means it does not expire. An invite lives
at most **24 h**: a signer gives it no more, and a reader refuses an invite
whose `expires_ms` is more than 24 h and 5 min after its own clock.

### Verification

A token is valid for Network `N` at time `now` when:

1. the encoded `Token` is at most 32904 bytes and decodes;
2. the envelope is 98..8192 bytes with version `0x01`, and its signature
   verifies for `N`;
3. the payload passes the rules above;
4. `expires_ms` is absent or greater than `now`;
5. `chain` (1..16 records, each at most 1536 bytes), merged into an empty
   roster of `N`, has every record accepted;
6. in that roster, the signer is a non-conflicting owner whose NodeID equals
   `node_id`.

The token is then *of* that Node; its Noise key is the owner's
`subject_noise_key`. Vector: `testdata/vectors/guest/tokens.json`.

## Guest handshake (pattern 0x05)

<!-- Source: go/guest_handshake.go, go/guest_identity.go, go/guest_admission.go, go/guest_roster.go, go/guest_dial.go -->

The guest dials the Node's Noise key with IK, pattern `0x05`, using the
device prologue with the **serving** Network's id and the application
identifier (handshake.md). Message 1 carries a `GuestHello`:

| Field | Network guest | Anonymous guest |
|---|---|---|
| `network` | its own NetworkID (32 bytes) | absent |
| `records` | its credentials, 1 to 16 | absent |
| `share` | a share token, or absent to redeem an invite | an anonymous share token, or absent to redeem an invite |
| `features` | its features (compression.md), if any | its features, if any |

The Node admits the guest when all hold:

1. the Node serves guests and is itself a non-conflicting owner with a
   NodeID; a Network guest, only if the Node is not `AnonymousGuestsOnly`
   (Store, below);
2. **identity**:
   - anonymous: `network` and `records` both absent;
   - Network guest: `network` is 32 bytes and not the serving Network;
     `records` (1..16, each at most 1536 bytes) merged into an empty roster
     of `network` are all accepted; that roster admits the dialer's static
     key as a **member** (owner chains are refused: a guest is a device)
     with `expires_ms > now` (no grace);
3. if `share` is present: it verifies for the serving Network (above), is a
   share, names this Node's NodeID, and its grantee equals the guest's
   (anonymous tokens only for anonymous guests and vice versa);
4. **revocations** (Network guest only, when `share` is present or
   `network` is tracked; Guest Network revocations, below): `network` is
   tracked, its guest roster loaded, or `share` is present and fewer than
   `MaxGuestNetworks` Networks are tracked, its guest roster then empty;
   `records` merged into a copy of that guest roster are all accepted; and
   that copy admits the dialer's static key as a member with
   `expires_ms > now`. A guest with no share of an untracked Network skips
   this step, and never makes its Network tracked;
5. if `share` is present: the application still honours the share
   (not revoked, not expired, not removed). If it does not, the Node
   **replies** with `GuestReply{share_ended: true}` and closes; only this
   case gets a reply;
6. if `share` is present and the guest's Network was not tracked: the Node
   tracks it, saving its empty guest roster (Store, below) before it
   replies.

Any other failure closes without reply. On admission the Node replies with
an empty `GuestReply`, or one stating its features when the `GuestHello`
stated features (compression.md). The guest connection expires at the earliest of the
member record's `expires_ms`, the token's, and the application's share
expiry; the Node closes it then.

Vector: `testdata/vectors/guest/hello.json`.

### Services on a guest connection

<!-- Source: go/guest_conn.go, go/conn.go, go/extension.go -->

On the Node's side of a guest connection:

| Admitted with | Service 0 (application) | Service 4 (invite) | Service 8 (revocations) | Services 16-255 (extensions) | Others |
|---|---|---|---|---|---|
| a share, Network guest | accepted | refused | one push at a time | accepted if an extension serving guests claims it | refused |
| a share, anonymous guest | accepted | refused | refused | accepted if an extension serving guests claims it | refused |
| no share | refused | one attempt per connection | refused | refused | refused |

On the guest's side, a connection made with a share takes the extension
streams the Node opens, of any extension service, up to its bound
(mux.md); one made without refuses them. The Node opens a stream of an
extension service only if an extension serving guests claims it, and
only to a guest admitted with a share.

Guest connections carry no roster sync, forwarding or WebRTC signalling;
a Network guest's revocations travel one way, on service 8 (Revocation
push, below). Refused streams get a reset with code 1, further invite
attempts code 0 (mux.md).

### Guest limits at a Node

<!-- Source: go/network.go (DefaultLimits), go/guest_conn.go -->

| Limit | Value |
|---|---|
| Guest handshakes in progress | 16 |
| Guest connections | 64 |
| Guest connections per grantee (anonymous guests with no share count as one grantee) | 8 |
| Invite redemptions in progress | 64 (one per share id at a time) |
| Tracked guest Networks (`Limits.MaxGuestNetworks`) | 64 by default, 1 to 2^20 |
| Revocation pushes per connection | 1 at a time |

A connection over a limit is closed after the handshake. A Network guest
with a share, of an untracked Network while `MaxGuestNetworks` are
tracked, is refused at step 4, closing without reply.

## Invite redemption (service 4)

<!-- Source: go/guest_accept.go, go/guest_accept_dial.go, go/guest_frame.go, go/guest_name.go -->

An invite is an invite token plus the private half of its `invite_key`,
given to the guest by the application. The guest connects with no share
and opens a stream of service 4. Each message on it is
`length(4, big-endian) | protobuf`, length at most **65536**; a longer
length aborts the stream. The guest writes one `InviteAccept`; the Node
answers one `InviteAccepted` and closes its write side.

`InviteAccept`:

- `invite`: the invite token;
- `signature`: Ed25519 by the invite key over
  `"<domain> invite v1" | 0x00 | h | grantee_id`, with `h` this connection's
  handshake hash (32 bytes) and `grantee_id` the guest's (32 bytes);
- `name_records`: Network guests only, optional, at most **4** roster
  envelopes (roster.md), each 98 to 1536 bytes: the guest Network's name
  proof, what `Roster.NameProof(key, 4)` gives beside the credentials the
  guest connected with;
- `data`: at most **1024** bytes, for anonymous and Network guests alike.

`data` is the application's: keywire bounds it and hands it to the
application deciding the redemption, which gives it its meaning. A guest
refuses to send more than 1024 bytes, more than 4 name records, or any
name record as an anonymous guest.

The Node decodes `InviteAccept` in closed form (no unknown field) with
`name_records` counted before any is allocated, and at most 16 records in
the token's `chain`; more resets the stream. Given `name_records`, the Node
builds a fresh roster of the guest's Network (the grantee's Network id,
under the Node's own signature domain) from the records of this
connection's `GuestHello` followed by `name_records`; it must accept every
record and have a network name. The fresh roster is keyed by the
grantee's Network id, so a name record of any other Network does not
verify. That name is what the application is handed as the guest
Network's name; without `name_records` it is handed none. A proof that
does not verify is not dropped silently: the redemption is refused, as
an honest guest's roster yields one that verifies.

The Node answers `REFUSED` unless the invite verifies for its Network, is an
invite of this Node, the signature verifies, `data` is within its bound,
and `name_records`, if any, come from a Network guest and prove its name.
It answers `BUSY` if the same share id is being redeemed on another connection
or 64 redemptions are in progress. Otherwise the application decides; on
acceptance the Node answers `ACCEPTED` with a share token that verifies for
its Network, is a share of this Node, names the guest's grantee, and
carries the invite's `share_id`. Redeeming the same invite again from the
same grantee yields the same share; a redemption by an anonymous guest
yields an anonymous share. The exchange is bounded by **5 s**.

The guest then dials again with the share in its `GuestHello`.

## Guests through a relay

A guest that cannot reach the Node directly presents its share, or its
invite with a relay-bound signature, in `RelayHello.guest` and forwards to
the token's Node; see relay.md. End to end it runs the same guest handshake
over the forwarded stream (with no share when redeeming an invite), and
with a share pushes its revocations over it as over a direct connection
(below).

## Guest Network revocations

<!-- Source: go/guest_revocations.go, go/guest_rosters.go, go/guest_roster_store.go, go/guest_admission.go, go/internal/roster/revocations.go, go/internal/roster/merge.go (ApplyRevocations, RestoreRevocations), go/nodekit/guest_rosters.go, ts/packages/keywire/src/guest/revocations.ts, ts/packages/keywire/src/roster/revocations.ts, ts/packages/keywire/src/guest.ts -->

A Network guest is admitted by credentials from its own Network `N`
(above), and its connection carries no roster sync, so without more the
Node would never learn that `N` revoked the device or removed the owner
that admitted it: a revoked device would get in until its member record
expires (up to 31 days), and statements it signed would still verify from
a proof. So every Network guest **pushes** its own Network's revocations
to the Node it is a guest of, and the Node keeps, for each guest Network
it tracks, a **guest roster** of them, against which it judges every guest
of `N`.

### Revocation set

A device's **revocation set** is every record its roster retains of kind 2
(revoke), 3 (owner-add), 4 (owner-remove) and 7 (genesis-retire): every
revoke, owner-remove and genesis-retire, and the owner-adds from genesis
that decide who is an ever-owner and who an active owner (roster.md,
Ownership, Retirement), so that the rest verify at a party holding nothing
else. Member, node and network records are never in it.

Each record authenticates itself: its signature binds `N`'s NetworkID and
the domain (roster.md, Envelope: `"<domain> roster v1" | 0x00 | 0x01 |
network_id(32) | payload`), and its signer must be an ever-owner of `N` by
the owner-adds beside it. Whoever pushes a record cannot make it say
anything `N`'s owners did not sign; the pusher's identity matters only to
bound abuse: who may push, how often, how much.

*Informative:* the largest record of the set is a genesis-retire of
**1230** bytes (roster.md, Canonical payload); an owner-add is at most
**260** (payload: `kind` 2, `seq` 9, `subject_noise_key` 34,
`subject_signing_key` 34, `name` 66, `node_id` 18), a revoke and an
owner-remove at most **142**.

### Revocation push (service 8)

Only a Network guest pushes, and only on a connection admitted with a
share: it opens a stream of service 8 to the Node. On every other guest
connection (no share, or an anonymous guest) the Node resets a service 8
stream with code 1. Owners are never guests, so no owner pushes.

Each message on the stream is `length(4, big-endian) | GuestRevocations`,
length 1 to **65536**; a zero or longer length aborts the stream. One
message is one **batch**:

```proto
// Service 8: a Network guest's revocation set, pushed to the Node it is a
// guest of, one batch per message.
message GuestRevocations {
  // records are roster envelopes of the guest's own Network, of kinds
  // revoke, owner-add, owner-remove and genesis-retire only: 1 to 512.
  repeated bytes records = 1;
}
```

The guest:

1. pushes once the connection is established, and again **500 ms** after
   its roster last changed whenever its revocation set then differs from
   the one it last pushed on that connection, for as long as the
   connection is open. At most one push runs at a time on a connection; a
   change during a push makes one more push after it.
2. orders the set: owner-adds first, by ascending depth of their signer
   from the genesis signer over ever-owners (the genesis self-signed
   owner-add first), then owner-removes, then genesis-retires, then
   revokes; within each, by record id (bytewise). Each record's signer is
   then an ever-owner by the records of its own batch or of an earlier
   one. It leaves genesis-retires out on a connection whose Node did not
   state feature bit 2 (compression.md): such a Node, of an earlier
   version, refuses a whole batch for one record of a kind it does not
   know, and with it the revokes beside it.
3. fills batches in that order, each with at most **512** records and an
   encoded message of at most 65536 bytes, every record in exactly one
   batch, writes them, and closes its write side.
4. reads until the Node ends the stream. A reset, or no end within
   **10 s**, abandons the push; the guest does not push again on that
   connection until its set changes again. The connection stays open.

*Informative:* at 263 bytes a record with its framing, a batch of 65536
bytes holds at least 249 records of the other kinds, and at least 53
genesis-retires at their largest; a typical set (a few owners, a few
revokes) is one batch.

The Node holds the guest roster for the whole push, from the stream's
receipt to its end, as a user of its own beside the connection. It holds
the connection's own guest roster, never one found by the Network's id:
if a Forget dropped it before the push began (and another guest tracked
the Network again), the push is refused and the new guest roster is
untouched. Holding it so, a
connection that closes mid-push neither drops the guest roster under the
push nor leaves it loaded once the push ends. It reads each batch in turn
and, before it reads the next:

1. decodes it in closed form (no unknown field), counting `records` before
   any is allocated: 1 to 512, each 98 to 1536 bytes;
2. parses every record as an envelope (roster.md, checks 1 to 9), each of
   kind 2, 3, 4 or 7;
3. merges the batch, as one merge of at most 512 envelopes (roster.md,
   Merge), into a copy of the guest roster of the connection's guest
   Network; every input must be accepted. A record identical to a held
   one (same record id) is accepted with no work, so a set pushed again
   on every connection costs one hash per record;
4. if the copy's retained records differ from the guest roster's, saves
   them (Store, below);
5. only then puts the copy in effect, and re-checks the guests of that
   Network (Live revocation, below).

A batch that fails any step is **refused whole**: nothing of it takes
effect and nothing is saved; earlier batches of the push stay in effect;
the Node resets the stream with code 1 and reads no further. When the
guest's write side ends after a whole batch, the Node closes its own. The
Node runs at most **one** push at a time on a connection, resetting a
second service 8 stream with code 1; bounds each push by **10 s**, then
resets it with code 0; and merges into one guest roster one batch at a
time, whichever connection it came on.

A device whose roster has revoked its own key pushes that revoke too; the
Node then closes its connection like any other revoked guest's.

Pushing is no condition of admission: a guest that pushes nothing still
connects, and its Network's revocations then reach the Node only through
the devices of that Network that push.

### Guest rosters

For each guest Network `N` it **tracks**, a Node holds a guest roster: a
roster of `N` under the Node's own domain, built and kept by the same
merge, retention and admission rules as any roster (roster.md), holding
only the records of kinds 2, 3, 4 and 7 that pushes brought it. Nothing else
is ever merged into it: a guest's credentials and a statement's proof are
merged into a **copy**, used once and dropped.

- **Revokes are permanent.** No record undoes a revoke: it bars its Noise
  key, and retention keeps the highest revoke per key, so no other revoke
  of the key shortens that (roster.md, Retention). A guest roster holds no
  member record, so the 60-day rule drops an unreferenced revoke 60 days
  after its `seq`: the same rule as `N`'s own roster, and no weaker than
  inside `N`. There too a revoke that
  no retained member or owner-add names is dropped 60 days after its
  `seq`, and a member record for that key signed later admits the key
  there as well. By then every member record `N` signed before the revoke
  has expired (31 days at most) and admits no one; only a member record an
  active owner of `N` signs for the key afterwards can, at the Node as in
  `N`, and an active owner may admit any key it likes. (Inside `N`, a
  revoke that a retained member record names is kept past 60 days; such a
  record is one an active owner signed for a key it had revoked, the case
  just described.)
- **Not forwarded.** A guest roster is the Node's alone: never merged into
  its own roster, never synced, never sent to any peer.

Uses:

- **Admission.** At every handshake with a share of a Network guest, and
  every one of a Network guest of a tracked Network, direct or through a
  relay, the Node merges the guest's `records` into a copy of `N`'s guest
  roster and judges admission in that copy (Guest handshake, step 4). A
  key `N` revoked is refused, and so is a member record whose signing
  owner `N` removed, or whose only chain runs through a removed owner: the
  merge's retention and admission drop it as `N`'s roster does.
- **Live revocation.** Each time a batch takes effect for `N`, the Node
  re-checks every guest connection of `N` (at most
  `GuestConnsPerNetwork`): it merges the `records` that connection was
  admitted with, which it keeps (at most 16, each at most 1536 bytes),
  into a copy of the new guest roster, and closes the connection if that
  copy no longer admits its guest as a member with `expires_ms > now`, as
  `Network.CloseGuests` closes a share's guests (extensions' role feeds
  count it, mux.md). The re-check loads the guest roster if no one holds
  it, and a guest roster that does not load, or was forgotten, admits no
  one. A Network guest's handshake, with a share or not and its Network
  tracked or not, notes the count of guest roster changes (a Network
  tracked or forgotten, a batch taking effect) before it is judged; if
  the count differs when its connection is tracked, it is judged again
  then, against whatever its Network's guest roster is by that time. A
  handshake judged while its Network was untracked thus sees a revoke
  that another guest of its Network tracked and pushed meanwhile, which
  the sweep, run before its connection existed, could not.
- **Statements.** `Network.VerifyGuestStatement` (API, below) verifies a
  statement of a device of `N` against a copy of `N`'s guest roster with
  the signer's proof merged into it, so that a revoked or removed signer
  fails, where the stateless `VerifyStatementProof` (roster.md) cannot
  tell.

### Store

A Node serving Network guests keeps its guest rosters in a
`GuestRosterStore`, and must. A Node cannot know beforehand whether a
share it signs names a Network or an anonymous key, so the choice is made
in its configuration:

| `Config.Guests` | `Config.AnonymousGuestsOnly` | `Config.GuestRosters` | The Node |
|---|---|---|---|
| nil | false | nil | takes no guests |
| set | false | required | takes anonymous and Network guests |
| set | true | must be nil | takes anonymous guests only |

`New` refuses every other combination: `Guests` with neither
`GuestRosters` nor `AnonymousGuestsOnly`, `AnonymousGuestsOnly` with
`GuestRosters` or without `Guests`, and `GuestRosters` without `Guests`.
Under `AnonymousGuestsOnly`, every Network guest is refused at the
handshake (step 1, closing without reply, with or without a share), its
Network is never tracked, `GuestNetworks` is empty and
`VerifyGuestStatement` fails `untracked`. A Node therefore never admits a
Network guest without remembering its Network's revocations: the store
fails closed.

- `Networks` gives the tracked Networks. The Node calls it once, in
  `New`; an error, a repeated id, or the Node's own Network fails `New`.
  More ids than `MaxGuestNetworks` (the limit was lowered, say) do not:
  the Node keeps every one tracked, so that no revocation is lost, and
  tracks no new Network until enough are forgotten to come under the
  limit. The Node holds that set of ids in memory.
- `Load` gives the records last saved for a tracked Network, none if it
  was saved with none. Loading a Network the store does not hold, as one
  whose file or records were lost, is an **error** (Go:
  `ErrGuestRosterMissing`), never an empty roster: only a Network saved
  with no records loads as empty. The Node restores them as a stored roster (at most
  2048 records, each at most 1536 bytes, checked before any is parsed; one
  merge at the storage limit, roster.md), each of kind 2, 3, 4 or 7 and
  accepted. A Load error, or a record that is not, fails closed: the
  Network's guests are refused, its pushes refused and its statements fail,
  each time, until a Load succeeds; the Node reports it (Errors, below).
- `Save` replaces the records kept for a Network with the guest roster's
  retained records, at most 2048. **Records take effect only after Save
  returns.** On an error nothing changes in memory: the batch is refused,
  and a handshake that would have tracked a Network is refused. Tracking a
  Network saves it with no records, so that it stays tracked across
  restarts.
- `Delete` forgets a Network: its records and its being tracked. Deleting
  an untracked Network is not an error.

The Node never calls the store concurrently for one Network; it may for
different Networks. Revocations survive a restart: a Node opened again on
the same store judges the next guest of `N` against what it saved.

### Tracking and forgetting

A Network becomes tracked automatically at the first handshake of one of
its devices admitted with a share (Guest handshake, step 6). At most
`Limits.MaxGuestNetworks` are tracked at once, counted atomically against
concurrent handshakes; only the Networks a store already held at `New`
can make more (Store, above). While that many or more are, a Network
guest of an untracked Network with a share is refused admission (fail
closed). Tracked Networks are never evicted.

`Network.GuestNetworks()` returns the tracked ids, sorted bytewise, for
an application to reconcile with its shares (and forget those it no
longer honours). It allocates only the result: at most
`MaxGuestNetworks` ids, or, while the store held more at `New` and not
enough have been forgotten since, that many. It is empty without
`Guests` and under `AnonymousGuestsOnly`.

`MaxGuestNetworks` is the caller's: default **64**, at least 1, at most
**2^20**, since a hosted Node may serve very many Networks. There is no
smaller cap.

The application calls `Network.ForgetGuestNetwork(N)` once it no longer
honours any share granted to `N`, as when its last share for `N` ends. For
a Network not tracked it does nothing; otherwise it calls `Delete(N)`; on an error it changes nothing and returns it. Then it
drops `N`'s guest roster from memory and from the tracked set, closes
every guest connection of `N`, and has every guest handshake of `N` in
progress start over.

After a Forget, a later handshake of a device of `N` with a share tracks
`N` again **from empty**. The revocations learned before are gone: until a
current device of `N` pushes again, a device `N` revoked before can get
in, and its statements verify. An application forgets `N` only when it no
longer honours any share of `N`.

### Known limits

- If, after `N` revokes a device, no current device of `N` connects to the
  Node again, the revoked device still gets in until its member record
  expires (at most 31 days after its `seq`): the Node learns revocations
  only from `N`'s devices that connect to it. *Recommended:* a Network
  whose devices are guests elsewhere gives its members short lifetimes
  (`Approval.Expires`, renewed by nodekit's `Renewal`), which bounds that
  window.
- A removed owner can still sign revokes, which keep counting (roster.md,
  Ownership): a leaked key of an owner `N` removed can revoke `N`'s
  devices at the Node, as it can inside `N`.

### Errors

A Node makes the failures of its guest rosters observable through
`Config.OnGuestRosterError(network, code, err)`, optional. It is called,
at most once per batch or event:

| Event | `code` | `err` |
|---|---|---|
| a pushed batch refused: decoding or its bounds (step 1) | `decode` | what failed |
| a record of a refused batch not of kind 2, 3, 4 or 7, or not parsing (step 2) | `kind`, or the record's rejection code (roster.md) | what failed |
| a refused batch's merge (step 3): the first input not accepted | its rejection code (roster.md), such as `signature`, `not_owner` or `limit` | what failed |
| `Load` failing, or a loaded record refused | `load` | the store's error, or the record's code |
| `Save` failing (a batch, or a tracking) | `save` | the store's error |
| `Delete` failing (`ForgetGuestNetwork`) | `delete` | the store's error |
| a handshake with a share refused while `MaxGuestNetworks` are tracked | `full` | `ErrGuestNetworksFull` |

`network` is the guest Network concerned. A push that times out or whose
stream the guest resets is no error of the guest roster and is not
reported. The hook is called from the goroutine already handling the
event (the push stream's, the handshake's, or the caller's for
`VerifyGuestStatement` and `ForgetGuestNetwork`), with no lock of the
Network held, after the event's own outcome is settled (the batch
refused, the handshake refused); it must return quickly, as the
connection or call it came from waits for it. A nil hook reports nothing;
a hook without `GuestRosters` fails `New`.

### Bounds and memory

- Per guest Network, a guest roster is bounded by the roster limits: at
  most 2048 retained records, of which at most 512 revokes and, with at
  most 32 ever-owners, at most 1024 owner-adds and 62 genesis-retires
  (two for each owner but the genesis); a genesis-retire at most 1230
  bytes and every other record at most 260, so at most 592620 bytes of
  envelopes. The store holds at most
  `MaxGuestNetworks` times that, or the number of Networks it held at
  `New` times that, whichever is more: tracking never adds a Network past
  the limit.
- In memory the Node holds the set of tracked ids (32 bytes each, as
  many as the store holds), and
  loads a guest roster **lazily**, when a handshake, a push, a re-check,
  a statement or a Forget needs it. It holds it only while a guest
  connection of that Network is open or such an operation runs, then
  drops it and loads it again when next needed. So the guest rosters in
  memory are at most those of the Networks with a guest connected or in
  handshake (`GuestConns` plus `GuestHandshakes`, 80 at the defaults),
  plus one copy per `VerifyGuestStatement` call in progress, which the
  caller bounds, as it bounds `VerifyStatementProof`'s fresh rosters.
  Holding every tracked guest roster would cost up to `MaxGuestNetworks`
  times 520 KiB, half a terabyte at 2^20: the connection limits, not the
  number of Networks served, bound the memory.
- Per push: one batch of at most 65536 bytes is read at a time, at most
  one push per connection, each at most 10 s. Per handshake: one copy of
  the guest roster and at most 16 records.

### API

Go:

```go
// GuestRosterStore keeps a Node's guest rosters across runs. Its methods
// are never called concurrently for one Network.
type GuestRosterStore interface {
	// Networks returns the Networks tracked, none at first.
	Networks() ([]NetworkID, error)
	// Load returns the records last saved for network, none if it was
	// saved with none; a Network it does not hold is an error
	// (ErrGuestRosterMissing).
	Load(network NetworkID) ([][]byte, error)
	// Save replaces the records kept for network, at most 2048, and
	// tracks it. The Node takes them only once saved.
	Save(network NetworkID, records [][]byte) error
	// Delete forgets network and its records.
	Delete(network NetworkID) error
}

// ErrGuestRosterMissing is a store's Load of a Network it does not hold.
var ErrGuestRosterMissing error

// MemoryGuestRosterStore keeps guest rosters in memory only; its Load of
// a Network not saved is ErrGuestRosterMissing.
func MemoryGuestRosterStore() GuestRosterStore

// MaxGuestNetworks bounds Limits.MaxGuestNetworks: 1<<20.
const MaxGuestNetworks = 1 << 20

// ErrGuestNetworksFull is what OnGuestRosterError is told with for code
// "full"; it wraps ErrBusy.
var ErrGuestNetworksFull error

// In Config:
	GuestRosters GuestRosterStore // required with Guests, unless AnonymousGuestsOnly
	// AnonymousGuestsOnly refuses every Network guest at the handshake, so
	// that Guests needs no GuestRosters.
	AnonymousGuestsOnly bool
	// OnGuestRosterError, if set, is told of each refused batch, store
	// failure and handshake refused for the limit. It must return quickly.
	OnGuestRosterError func(network NetworkID, code string, err error)
// In Limits:
	MaxGuestNetworks int // default 64, 1 to 1<<20

func (n *Network) VerifyGuestStatement(network NetworkID, st Statement, purpose string, proof [][]byte) (Peer, error)
func (n *Network) ForgetGuestNetwork(network NetworkID) error
func (n *Network) GuestNetworks() []NetworkID
```

- `VerifyGuestStatement` applies the statement checks 1 to 6 (roster.md,
  Statements); then fails `untracked` if `network` is not a tracked guest
  Network (the Node's own Network never is: `Roster.VerifyStatement`
  verifies those); then takes the proof as `VerifyStatementProof` does (1
  to 16 records of at most 1536 bytes each, checked before any is parsed)
  but merges it into a copy of the guest roster, every record accepted,
  else `proof`; then judges standing in that copy (`conflict`,
  `not_signer`) at the Node's roster clock and domain. It returns the
  signer's `Peer` in `network`, as `VerifyStatementProof` does. Failures
  are `*StatementError`, but for a store error, which it returns as it
  is. It neither tracks `network` nor changes its guest roster.
- `VerifyStatementProof` is stateless: it sees no revocation.
- `Limits.MaxGuestNetworks` 0 takes 64; a negative value, or one above
  2^20, fails `New`.
- The guest side asks nothing of the application: `DialGuest` and
  `DialGuestRelay` with a share push the Network's revocation set, and
  push again as its roster changes. `DialAnonymous` and
  `DialAnonymousRelay` push nothing.
- nodekit's `GuestRosterDir(dir)` is a file-backed store (nodekit.md).

TypeScript has no Node that serves guests: it is a guest only. `dialGuest`
and `dialGuestRelay` with a share and a Network identity (`guestNetwork`,
`roster`) push `roster`'s revocation set on the `GuestConn`, and again
500 ms after each change of it while the connection is open, as above.
One worker pushes; a change while it pushes sets a single flag, so at
most one push runs and one more waits however often the roster changes.
They learn of a change by `Roster.watch(f): () => void`, which calls `f`
after each `apply` that changes the retained records. At most **64**
watch one roster at once, one more throws `RangeError` (the dial throws
it before its handshake, closing the path), and each such `GuestConn`
holds one until it closes. What a watcher throws is dropped: the other
watchers are still called, and the merge stands. An anonymous guest
pushes nothing.

### Tests

- Vectors, Go and TypeScript, `testdata/vectors/guest/revocations.json`:
  the revocation set of fixed rosters, ordered and split into batches,
  byte for byte, including a set of more than one batch; batches merged
  into fixed guest rosters at a fixed `now`, accepted, or refused whole
  (a flipped byte in one record, a member or node record, a record of
  another Network or domain, a signer's owner-add only in a later batch,
  513 records, a record of 1537 bytes, a message of 65537 bytes); and
  fixed credentials admitted or refused by the result. They include a
  retired genesis owner: a set with a genesis-retire after the
  owner-removes, a genesis-retire taken before its pinned owner-add in
  one batch, one signed by the genesis key refused, and the retired
  genesis owner's owner-remove still counting; and an older revoke of a
  revoked key, also one signed by an owner since removed, which leaves the
  key refused.
- Go: a guest whose Network retired its genesis owner pushes the
  genesis-retire to a Node stating feature bit 2, and the set without it
  otherwise, which the Node takes whole.
- Go and TS interop (`go/cmd/keywire-peer` as the Node, TS as the guest),
  and Go alone:
  - a push accepted and the guest roster saved; the same push again
    changing nothing and saving nothing;
  - a bad batch refused whole, nothing of it saved, the earlier batches
    of the push kept;
  - a live disconnect: `N` revokes a connected guest device, another
    device of `N` connected to the Node pushes, and the revoked device's
    connection closes; its next handshake is refused;
  - an owner-remove pushed, after which a device whose member record that
    owner signed is refused at the handshake, and closed if connected;
  - admission refused while `MaxGuestNetworks` are tracked, for a guest of
    a new Network with a share, while guests of tracked Networks get in;
  - a store holding more Networks than `MaxGuestNetworks`: `New`
    succeeding and keeping all of them, guests of each judged against
    their guest rosters, a new Network refused until enough are
    forgotten to come under the limit;
  - `GuestNetworks` giving the tracked ids sorted, after tracking, a
    restart and a Forget;
  - an invite-only handshake of a tracked Network judged against its guest
    roster (a revoked device refused), and one of an untracked Network
    tracking nothing;
  - `AnonymousGuestsOnly`: anonymous guests admitted, every Network guest
    refused with no reply, with or without a share, nothing tracked;
  - `ForgetGuestNetwork`, then a handshake with a share tracking `N` again
    from empty, the revoked device getting in until a current device
    pushes again;
  - Save before effect: a failing Save leaves the guest roster, the
    connected guests and admission unchanged and refuses the batch; a
    failing tracking Save refuses the handshake;
  - a restart on the same store keeping the revocations and the tracked
    Networks;
  - a tracked Network's records lost from the store once its guest roster
    left memory (nodekit: its file deleted): its revoked guest, and every
    other, refused, the hook told `load`;
  - an invite-only handshake judged while its Network was untracked,
    paused before its connection is tracked while another guest tracks the
    Network and pushes its revoke, closed once tracked;
  - a push paused before it holds its guest roster while a Forget drops
    the Network and another guest tracks it again: the push refused, the
    new guest roster unchanged;
  - a connection closed between a batch's receipt and its merge: the
    batch takes effect, and the guest roster leaves memory after the
    push;
  - `VerifyGuestStatement` verifying a statement, then failing
    `not_signer` once its signer's revoke or its owner's removal is
    pushed, while `VerifyStatementProof` still verifies it; `untracked`
    for an untracked Network;
  - service 8 refused, code 1, on a connection without a share and from
    an anonymous guest, and a second concurrent push refused;
  - `New` refusing each configuration the Store table refuses, and
    `MaxGuestNetworks` out of range;
  - `OnGuestRosterError` called once per refused batch with the first
    failing check's code (`decode`, `kind`, `signature`, `not_owner`,
    `limit`), for a failing Load, Save and Delete, and for a handshake
    refused while full; not for an accepted batch; called with no lock
    held (a hook calling `GuestNetworks` does not deadlock);
  - a guest that pushes nothing still connecting;
  - TS: changes during a stalled push queuing at most one push more, an
    anonymous guest pushing nothing, a guest with no share pushing
    nothing.
