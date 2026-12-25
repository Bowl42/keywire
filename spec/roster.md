# Roster

A Network's membership is a set of signed **records**. Every device keeps
the set, merges records it receives, and derives from it, deterministically,
who is admitted. Two devices holding the same records compute the same
state.

## Envelope

<!-- Source: go/internal/roster/envelope.go, go/internal/roster/sign.go, go/internal/roster/limits.go, proto/keywire/v1/roster.proto -->

Records are not protobuf messages; each is an envelope of fixed layout:

```
version(1) = 0x01 | signer(32) | signature(64) | payload(1..1439)
```

- Total size 98 to **1536** bytes (header 97 bytes).
- `signer` is the signing owner's Ed25519 public key; `signature` is over

  ```
  "<domain> roster v1" | 0x00 | 0x01 | network_id(32) | payload
  ```

  verified as in identity.md.
- `payload` is a `RecordPayload`, kept byte for byte: envelopes are stored
  and sent unchanged and never re-encoded.
- The **record id** is `SHA-256(envelope)`, over all its bytes.

## Canonical payload

<!-- Source: go/internal/roster/scan.go -->

A reader parses the payload itself rather than with a general protobuf
decoder, and rejects any encoding but the canonical one:

- Each tag is a minimal varint; field numbers 1 to 14 only; wire type 0
  (varint) for fields 1, 2, 5, 11 and 2 (length-delimited) for the rest.
- Fields appear in strictly ascending order. Only `endpoints` (7),
  `relays` (9), `pinned_owner_adds` (12) and `relay_ids` (14) may repeat,
  consecutively.
- Varints are minimal (no trailing `0x00` continuation), at most 10 bytes,
  and the tenth byte at most `0x01`.
- No field carries its default: varint values and lengths are non-zero.
- `kind` is 1 to 8; `temporary` is exactly 1; `seq` and `expires_ms` are at
  most `2^53 - 1`.
- `subject_noise_key` and `subject_signing_key` are 32 bytes; the noise key
  is not all zero; the signing key is a valid signing key (identity.md).
- `name` is a valid record name (identity.md).
- `meta` is **1 to 256** bytes, of any value: what the application says of
  the device; keywire only bounds it and hands it back.
- `endpoints`: at most **6**; `relays`: at most **2**; each a `ws` or
  `wss` URL of at most **128** bytes in the URL grammar (README.md), none
  repeated within its field.

  *Informative:* a Node is commonly reachable several ways at once: a
  public or tunnel name, and on each LAN a multicast DNS name plus an IPv4
  and an IPv6 address, which matter where multicast DNS does not resolve.
  Six covers a public name and a tunnel name with two LAN families, or a
  dual-stack LAN of two interfaces, without leaving a dialer many dead
  paths to race. 128 bytes fits a long tunnel or overlay host name with a
  port and a path. The fullest node record without `relay_ids` is 1481
  bytes, under the 1536-byte envelope, and 2048 records of 1536 bytes are
  the 3 MiB roster bound. Two relay ids add 68 bytes, so a node record that
  has them cannot fill every other field: one that would pass 1536 bytes
  is not signed.

  *Informative:* the fullest member record is `kind` 2, `seq` 9,
  `subject_noise_key` 34, `subject_signing_key` 34, `expires_ms` 9,
  `name` 66, `meta` 259 (tag 1, length 2), `temporary` 2 and `app` 66: a
  payload of 481 bytes and an envelope of **578**; without an app, 415 and
  512.
- `app` is 1 to **64** bytes, each one of `a-z`, `0-9`, `.`, `-`, `_` (the
  grammar of the application identifier, identity.md).
- `relay_ids`: at most **2** entries of 32 bytes, and if there are any, as
  many as `relays`, whose entries they identify in the same order.
- `node_id` is 16 bytes, not all zero.
- `pinned_owner_adds`: **1 to 32** entries, each a record id of 32 bytes,
  in strictly ascending byte order (so none repeated). Each entry is
  checked as it is read: an empty one is `default_encoded`, one of another
  length `key`, a 33rd, or one not above the one before it, `pin`. The
  fullest genesis-retire, `seq` at its bound and 32 entries, is a payload
  of 1133 bytes and an envelope of **1230**.
- For a member, `expires_ms <= seq + 2678400000` (31 days); for a service,
  `expires_ms <= seq + 3888000000` (45 days).

Fields each kind requires (R), allows (O) or forbids (-):

| kind | seq | noise | signing | expires | name | endpoints | node_id | relays | meta | temporary | pinned | app | relay_ids |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 member | R | R | O | R | R | - | - | - | O | O | - | O | - |
| 2 revoke | R | R | - | - | - | - | - | - | - | - | - | - | - |
| 3 owner-add | R | R | R | - | R | - | R | - | - | - | - | - | - |
| 4 owner-remove | R | - | R | - | - | - | - | - | - | - | - | - | - |
| 5 node | R | - | - | - | R | O | - | O | O | - | - | - | O |
| 6 network | R | - | - | - | R | - | - | - | - | - | - | - | - |
| 7 genesis-retire | R | - | R | - | - | - | - | - | - | - | R | - | - |
| 8 service | R | R | R | R | R | - | R | - | O | - | - | R | - |

Meaning: a **member** may connect until `expires_ms`, and if it carries
`subject_signing_key`, sign statements with that key (Statements, below);
a **revoke** bars a
Noise key for good; an **owner-add** makes a signing key an owner, with
its Noise key and NodeID; an **owner-remove** ends an owner's grants (its
revocations keep counting); a **node** record is an owner's or a service's
own name, direct `endpoints`, `relays` and `meta`; a **network** record
names the Network;
a **genesis-retire**, signed by an owner other than the genesis owner,
ends the genesis owner's grants but for the owner-adds it pins
(Retirement, below); a **service** makes a signing key, with its Noise key
and NodeID, a Node that serves one application until `expires_ms`: it is
reached as an owner is, but the only record it may sign is its own node
record. `app` is the application the key belongs to as the **owner that
signed the record decided**, never what the device claims.

## Rejection codes and check order

<!-- Source: go/internal/roster/errors.go, go/internal/roster/envelope.go (parse), go/internal/roster/scan.go, go/internal/roster/merge.go -->

The vectors expect the first failing check's code, so the order matters:

| # | Check | Code |
|---|---|---|
| 1 | envelope size outside 98..1536 | `size` |
| 2 | version byte not `0x01` | `version` |
| 3 | signer not a valid signing key | `signer_key` |
| 4 | signature invalid | `signature` |
| 5 | payload scanned field by field, in byte order: truncated tag, varint or length | `trailing` |
| | non-minimal or overlong varint | `varint` |
| | field number not 1..14 | `field_unknown` |
| | wrong wire type | `wire_type` |
| | repeated non-repeatable field | `field_duplicate` |
| | field number lower than the previous | `field_order` |
| | zero varint or empty bytes (fields other than 7, 9) | `default_encoded` |
| | `kind` above 8 | `kind` |
| | `temporary` not 1, `seq`/`expires_ms` above 2^53-1 | `range` |
| | key or pinned record id length not 32 | `key` |
| | more than 32 pinned record ids, or one not above the one before | `pin` |
| | bad name / meta longer than 256 bytes / endpoint or relay (count or form) / node_id | `name` / `meta` / `endpoint` / `node_id` |
| | bad app / relay id of another length, or a 3rd | `app` / `relay_id` |
| 6 | a required field missing (checked by field number) | `field_missing` |
| 7 | a forbidden field present | `field_forbidden` |
| 8 | subject noise key all zero, or subject signing key invalid | `key` |
| 9 | member `expires_ms` beyond `seq` + 31 days, or a service's beyond `seq` + 45 days | `range` |
| | relay ids, but not as many as `relays` | `relay_id` |
| 10 | self-signed owner-add whose signer's NetworkID is not this Network; owner-remove of the genesis key; genesis-retire whose subject's NetworkID is not this Network, or signed by its subject | `genesis` |
| 11 | member whose `expires_ms`, or service whose `seq` + 45 days, is more than 7 days past | `expired` |
| 12 | signer never an owner (and record not already held), but for a service's own node record (Merge, below) | `not_owner` |
| 13 | the merged state exceeds a limit | `limit` |

A missing `kind` fails at step 6.

## Ownership

<!-- Source: go/internal/roster/ownership.go -->

From the set of records:

1. **Genesis**: among owner-adds whose signer equals `subject_signing_key`
   (self-signed), the highest (below). Step 10 above ensures its signer is
   the key the NetworkID was derived from.
2. **Ever-owners**: the closure from the genesis signer over owner-adds
   (signer to subject), ignoring removal.
3. **Removed**: the `subject_signing_key` of every owner-remove signed by an
   ever-owner.
4. **Active owners**: the same closure from the genesis signer, not
   entering removed keys (so owners added only through a removed owner lose
   standing unless another chain reaches them).

Step 4 holds until the genesis owner is retired (below).

**Higher** orders two records: for members, greater `expires_ms` first;
then greater `seq`; then the greater record id (bytewise).

### Retirement

<!-- Source: go/internal/roster/ownership.go (discover, retires), go/internal/roster/remove.go (RetireGrants) -->

A genesis-retire is an owner-remove of the genesis owner, which no
owner-remove may name: it ends the genesis owner's **grants** (owner-adds,
members, node and network records, its own Noise key), and, as with every
removed owner, not what it **takes away** (revokes, owner-removes,
genesis-retires), since a take-away signed after the key was stolen cannot
be told from one signed before. With no order between records but their
set, the outcome where retirements conflict is that no owner is left,
never that the genesis owner, or an owner only it vouches for, comes back.

From the records, with `A` the genesis signer:

1. For each ever-owner other than `A`, its genesis-retires: those it
   signed whose subject is `A`. Those of other subjects or signers fail
   step 10 or `not_owner`.
2. **Retired** when any ever-owner other than `A` signed one. Nothing
   undoes it.
3. A signer's **pins**: the `pinned_owner_adds` of its genesis-retire if
   it signed exactly one; **none** if it signed two or more of different
   record ids, whatever they pin (a signer retires once; two cannot be
   told apart, and one cannot replace the other).
4. Once retired, `A` is **removed** too.
5. For each subject `S` other than `A`, its genesis owner-add is the
   highest owner-add signed by `A` naming `S`. `S` is a **root** when the
   record id of that owner-add is among the pins of every signer of a
   genesis-retire. A higher owner-add by `A` naming `S`, as a stolen key
   may sign, leaves `S` without a root rather than in its place.
6. **Active owners**: the closure from the roots over owner-adds signed
   by active owners, not entering removed keys. `A` is not one, and its
   other owner-adds count for nothing.
7. **Orphaned** when retired and no owner is active: nothing is admitted.
   A Network cannot recover from it; its devices need a new Network.

A pinned genesis owner-add counts for its subject as an active owner's
owner-add would (Admission, Credentials). Ever-owners are unchanged by
retirement: an owner the genesis owner added and that no pin names is
still an ever-owner, whose revokes and owner-removes count and whose
records a stored roster still restores.

Each step reads only what retention keeps whole (each owner-add key's
highest, each owner-remove subject, and of each signer's genesis-retires
whether it has none, one or more), so the result is the same over the
records of a merge before retention and over those retained, and the
same whatever the order and batches in which records arrive.

*Informative:* what this guarantees is that no key the retiring owner did
not pin, nor any owner such a key adds, gains standing; not that an owner
remains. Any ever-owner's key, the stolen genesis key included, can still
make the Network orphaned: by a genesis-retire pinning other owner-adds,
by two genesis-retires, by removing every owner, or by a higher genesis
owner-add of a pinned subject. Retiring the genesis owner is for a genesis
key believed stolen or one being given up; retiring early does not guard
against another owner's stolen key, which cannot take a Network over
either way.

*Informative:* a device of an earlier version refuses a genesis-retire
(`kind`) one record at a time, in roster sync and in credentials alike,
and keeps the genesis owner's grants, as before; the retirement holds
only on devices that read it, and fully once every device that admits
connections does. A party that has only the NetworkID and a few
credentials (a relay, a statement's signer proof, a Node meeting a
Network guest first) sees no genesis-retire: the NetworkID is the genesis
key's hash, and those records still chain to it. A stored roster holding
a genesis-retire does not restore on an earlier version.

## Admission

<!-- Source: go/internal/roster/admission.go, go/internal/roster/state.go -->

- **Revoked keys**: subjects of revoke records signed by any *ever*-owner.
- Only records signed by *active* owners count for owner-add, member and
  service below, and once the genesis owner is retired, the genesis
  owner-adds it pins (Retirement).
- **Blocked keys**: the `subject_noise_key` of every owner-add signed by an
  ever-owner whose subject signing key is removed, the genesis key once
  retired included.
- **Members**: for each Noise key, its highest member record; admitted
  unless revoked or blocked, while `expires_ms > now - 300000` (5 minutes of
  grace for clock skew). A member's **signing key** is the
  `subject_signing_key` of that same record, or none if it has none: a
  lower record's key, even an unexpired one's, counts for nothing.
- **Owners**: each active owner key with its highest owner-add (by `seq`,
  then id) as subject. Its name, meta, endpoints and relays come from its own
  highest node record if any, else the name from the owner-add. Owners
  sharing a NodeID are in **conflict** and not admitted. A revoked owner
  Noise key is not admitted. An admitted owner's Noise key is an owner even
  if a member record also names it; that member record then gives the key
  no member signing key.
- **Services**: for each `subject_signing_key` that is not an ever-owner's,
  its highest service record, by `seq`, then id, and not by expiry as a
  member's: a service given another Noise key is admitted by that one
  alone. If its Noise key is revoked, blocked or an owner's, or the record
  has expired, the service is not admitted, and no lower record takes its
  place, then or later (Retention). Of services with one
  Noise key, the one with the highest record holds it. It is admitted
  while `expires_ms > now - 300000`, and a member record naming its Noise
  key counts for nothing. Its name, meta, endpoints, relays and relay ids
  come from its own highest node record if any, else name and meta from
  the service record.

  A service whose NodeID an owner has, or another of these services, is in
  **conflict** and not admitted; the owner is unaffected. A lapsed service
  holds its NodeID until its record is dropped; one that is not admitted
  for its Noise key holds none.
- **Network name**: of the network records signed by active owners, the
  highest `seq`; on a tie the greater signer key (bytewise).

Relays and guest admission check member and service expiry with no grace
(`expires_ms > now`).

## Retention

<!-- Source: go/internal/roster/retain.go -->

After each merge a device keeps only:

- one record per key, the highest of each group except owner-remove, which
  keeps the **lowest** record id:

  | kind | key |
  |---|---|
  | member | (signer, subject noise key) |
  | owner-add, service | (signer, subject signing key) |
  | node, network | signer |
  | revoke | subject noise key |
  | owner-remove | subject signing key |

- of genesis-retires, for each signer, the **two** of lowest record id:
  one stands for its pins, two for its having signed more than one,
  whichever others arrive;

- not: member, service, node and network records signed by a removed owner
  (the genesis owner once retired);
- not: members whose `expires_ms` is more than 7 days (604800000 ms) past;
- not: services whose `seq` is more than 52 days (4492800000 ms: the 45 a
  service may live and those 7) past, whenever they expired;
- not: node records of a signer that is no ever-owner and that no retained
  service record names;
- not: revokes whose `seq` is at least 60 days (5184000000 ms) past, unless a
  retained member, service or owner-add names the same Noise key.

*Why a service is kept by its `seq`:* the highest record of a service is the
one that counts, not the last to expire as of a member. Dropped once it had
expired itself, it would leave the place to a lower one that expires later,
and the Noise key it replaced, or the application, would be back: from a
record of another owner, or one its holder kept and brings in a handshake.
Every lower record has expired within 45 days of the highest one's `seq`.

*Why a service lives 45 days at most:* it is gone within 52 days of its
`seq`, before the revoke of its key may be. Were it the longer lived, a
Node away for that long could bring a revoked key back. This holds where
clocks do: a record signed with a `seq` far ahead lives that much longer,
and an owner away for more than 60 days, that knows of no revoke, can grant
the key anew when it is back.

All revokes of a key bar it alike, but they are dropped by age, counted from
`seq`: the one kept MUST be the highest. A revoke then never bars its key
for less time because the device received another of that key, whatever
that one's `seq`, record id or signer, and whichever came first. An
owner-remove is never dropped, so any one of a key's does.

A Node's guest rosters (guest.md), which hold only revokes, owner-adds,
owner-removes and genesis-retires of another Network, are retained by exactly these
rules; holding no member record, they drop an unreferenced revoke 60 days
after its `seq`.

A member's signing key is not a retention key: a member record is kept,
replaced and dropped by (signer, subject noise key) alone, whatever key it
carries, so the counts and bounds above hold whatever keys members carry.

## Merge

<!-- Source: go/internal/roster/merge.go, go/internal/roster/limits.go -->

Merging a batch of at most **512** envelopes (a stored roster, one roster
sync's records, or an owner's removal: 2048):

1. An envelope identical to a held record (same id) is accepted with no
   change. Every other envelope is parsed and checked (steps 1-11 above).
2. Ownership is computed over held plus newly parsed records. A new record
   whose signer is not an ever-owner is rejected `not_owner`, but for a node
   record whose signer is the subject signing key of a service record that
   an ever-owner signed and that is held or in the batch, one refused
   `expired` included (so that a stored roster still loads); the rest are
   accepted, even if retention then drops them. Records in one batch may
   arrive before the owner-add of their signer.
3. Retention and admission are recomputed over the result.
4. If the result has more than **32** ever-owners, **2048** records,
   **1024** service records and node records of signers that are not
   ever-owners together, or **512** revokes, or more than **256** members or
   **256** services by the count below, the whole merge is undone and each
   newly accepted input reports `limit`. The bound on what services take
   leaves room for revokes and owner-removes, however many services one
   owner's key signs.

A merge reports, per input, whether it was accepted, its code, and whether
it added a retained record; and whether the retained set changed.

### Counting members and services

<!-- Source: go/internal/roster/state.go (taken, crowds) -->

What is counted is every member and service that is admitted or may come to
be, not those admitted now. A record **counts** when an active owner signed
it, `expires_ms > now - 300000`, and no revoke of an ever-owner names its
Noise key. Then:

- **Members** are the different `subject_noise_key`s of the member records
  that count.
- **Services** are the different `subject_signing_key`s of the service
  records that count, but for those of ever-owners.

So one that admission passes over takes room all the same: below a higher
record that has expired, in conflict over a NodeID, or with a Noise key that
a service, an owner or a removed owner has.

A merge over either limit is refused only if it also makes that count
greater than it was before, both taken at `now`. A stored roster is opened
whatever the counts are: every other bound holds, its records at most 2048.

*Why not those admitted:* one passed over may be admitted later with nobody
signing it anew. Services in conflict with one that lapsed all come out as
its record is dropped; those with the NodeID of an owner, as that owner is
removed; those below an owner's expired records, as it is removed where they
lead the clock too far for a copy to pass them; members with the Noise key
of a lapsed service, as that is dropped. Had they not been counted when they
were signed, the roster would pass the limit on its own, and from then on
undo every merge, a revoke and a removal included. One owner's key could so
make it unusable for good.

*Why this count only shrinks:* no fewer are counted than admission admits,
and, of what a roster goes through, time, revokes, owner-removes,
genesis-retires and an owner's removal with the copies it signs never make
the count greater. Records only expire. A revoke is kept as long as a record
it bars is. An owner once is an ever-owner for good. Active owners grow in
number by an owner-add alone; a removal signs those only for owners active
before it, and its copies name the keys their originals named and expire no
later. The keys of removed owners are counted although no member or service
is admitted by one, since an owner added again with another Noise key frees
the first. An owner-add that gives an owner its standing back, and with it
what that owner signed, may pass the limit: then it is the owner-add that is
refused.

*Why the greater count too, and why a stored roster opens:* a roster may
hold too many already, stored by a version that counted only those admitted,
or by a clock ahead of this one. It still takes what takes a key away, and
no member or service more, until it is within the limits again.

### Limits

| Limit | Value |
|---|---|
| Envelope | 98 to 1536 bytes |
| Records per merge | 512 (2048 when restoring storage, syncing or removing an owner) |
| Owners (ever) | 32 |
| Retained records | 2048 |
| Members, admitted or not yet (Counting members and services) | 256 |
| Services, admitted or not yet | 256 |
| Service records and the node records services sign | 1024 |
| Lead of a seq over the clock, to outrank another owner's record | 8 days |
| Retained revokes | 512 |
| Credentials | 16 records |
| Owner chain depth | 8 |
| Pinned owner-adds per genesis-retire | 32 |
| Member lifetime | 31 days from `seq` |
| Service lifetime | 45 days from `seq` |
| Member and service admission grace | 5 min |
| Expired member retention | 7 days |
| Service retention, expired or not | 52 days from `seq` |
| Unreferenced revoke retention | 60 days from `seq` |
| Statement purpose | 1 to 64 bytes |
| Statement data | 0 to 1024 bytes |
| Statement | 99 to 1186 bytes |
| Signer proof | 16 records |

## Signing new records

<!-- Source: go/internal/roster/sign.go (NextSeq), go/roster_grant.go, go/roster_remove.go -->

- `seq = max(last_own_seq + 1, now_ms)`, where `last_own_seq` is the
  highest seq the signer has used or holds. For a network record, the
  highest seq of the network records of every active owner is used too, so
  the newest name wins; for a service record, that of the service records
  active owners signed for its signing key. No other record matters: a
  removed owner's owner-adds, owner-removes and revokes are kept, and one at
  the greatest seq would hold off every new name for good.
- An owner MUST NOT follow a seq another key signed that is **8 days** or
  more ahead of its clock, unless its own is past it: it would spend the seqs
  it has left, up to 2^53 - 1, after which it can sign no revoke. It refuses
  to sign such a record instead; the way out is to remove the owner that
  signed so far ahead. The bound is what is left of the 60 days a revoke is
  kept after the 52 a service record is, so that a record signed at it still
  goes before a revoke of its key signed now.
- The payload is encoded canonically (deterministic protobuf satisfies the
  rules above) and must itself pass them.
- *Informative:* when one owner removes another, it signs the owner-remove,
  then re-signs, with its own key, the owner-add of every other owner whose
  only chain runs through the removed owner, and then every admitted member
  whose record the removed owner itself signed; all go in one merge. What an
  owner added again so signed goes on counting as it is, and is not
  re-signed: a copy beside each of its records could pass the limits.
  An owner cannot remove itself; once the genesis owner is retired, nor
  the last owner left. Each re-signed record takes the signer's next seq,
  and a member its old `expires_ms` cut to that seq plus 31 days. Those that
  must be above another owner's record (services, the Network's name) come
  last, the lowest first. A re-signed record that cannot be signed so (its
  seq would pass 2^53 - 1, or follow one 8 days ahead) is left out rather
  than failing the removal, so no record another key chose the seq or expiry
  of holds a removal off, or spends the signer's seqs. An owner-add follows
  no other record's seq, so it is left out only where the signer itself has
  used all but the last few seqs, and then every member and service after it
  is too: that owner, with all it granted, is one no more until another owner
  adds it. (Go: `SignGrants`.)
- With an owner-remove or a genesis-retire, an owner MUST re-sign the
  highest record of each service that the owner going signed itself, whether
  or not it admits anything: also one whose key is revoked, that has expired
  or is in conflict, but not one past its retention. The copy keeps its
  fields, `expires_ms` cut to its seq plus 45 days, and its `seq` is above
  that of every service record the owners left, those added again included,
  signed for that signing key or that Noise key. Without it, a lower record
  of another owner would count again, and let back in the Noise key it
  replaced. Only a copy whose seq the rule above forbids is left out: the
  record of the owner left that signed so far ahead then counts.
- Where another service, by a higher record, holds the Noise key of the
  record copied, the copy MUST NOT take that key from it: it names the
  signing key alone, with the id of the record copied as its
  `subject_noise_key`, the first 16 bytes of that as its `node_id`, and an
  `expires_ms` of 1. No device has such a key, and it admits nothing; it only
  keeps lower records of that signing key from counting. So a removal signs
  no more service records than it drops, and always fits the bound on them.
- *Informative:* a service in conflict with one the owner going added so
  stays in conflict until one of the two is revoked or granted anew.
- *Informative:* an owner retires the genesis owner once in a Network's
  life (Go: `Roster.RemoveOwner` of the genesis key): in one merge, it
  re-signs every admitted member and the Network's name that only the
  genesis owner signed; revokes the genesis Noise key, unless already
  revoked or 512 revokes are held (a stolen key filling them must not
  hold off its retirement; retirement blocks that Noise key anyway); and
  signs the genesis-retire pinning the highest genesis owner-add of every
  active owner the genesis owner added. It refuses once retired, since its
  own second genesis-retire would void its first, and where it would not
  itself be an owner after. The Network's name is re-signed last, with a
  seq above the names of the owners left only: the genesis key's own,
  dropped by the retirement, and a removed owner's do not count, whatever
  seq they carry; past 2^53 - 1 it is left out, the name then being
  another owner's.
- *Informative:* renewing a member is signing a new member record; nothing
  in the protocol renews automatically.
- Every record an owner signs in place of a member's (a renewal, nodekit's
  `Renewal`, the re-signing before an owner-remove above) MUST carry the
  member's current signing key forward: the same `subject_signing_key` as
  the record that admits it, or none if that has none. Since the highest
  member record alone gives the key, a member record without one, once
  highest, **drops** the key, and one with another key **replaces** it;
  either ends every statement of the old key (Statements, below). In Go a
  `GrantMember` carries `Grant.Signing` (zero for none), and
  `Roster.Members` reports the key as `Member.SigningKey`, which a renewal
  copies; a grant built without it drops the key. That is the only way to
  drop a key short of a revoke, and an application does it on purpose. A
  record that changes or drops a key takes effect only once it is the
  highest (greater `expires_ms` first), so a revoke, not a shorter grant,
  ends a key at once. `Grant` checks a member's `Signing`, when not zero,
  as a valid signing key.

## Credentials

<!-- Source: go/internal/roster/credentials.go, go/internal/roster/network.go, go/handshake.go, go/relay_handshake.go (relayRecords) -->

A device's credentials let a party that has none of the roster admit it:
its admitting record and the owner-adds linking that record's signer to the
genesis owner, so that a fresh roster built from them alone admits it.

1. The key must be admitted now; take its admitting record (its highest
   member record, for an owner its highest owner-add, or for a service its
   highest service record).
2. If it is the genesis owner's self-signed owner-add, stop.
3. Find the shortest chain of owner-adds from the genesis signer to the
   record's signer over active owners (breadth first), once the genesis
   owner is retired leaving it only by the owner-adds pinned; at equal
   depth, use the highest owner-add. Give none if the signer is deeper than **8**, or
   for an owner, if the subject would be deeper than 8.
4. Append, for the signer, the owner-add that made it owner, and move to
   that record's signer; stop after appending the genesis self-signed
   owner-add. Give none if the list would exceed **16** records.

The list is ordered admitting record first, genesis last. Vector:
`testdata/vectors/roster/credentials.json`.

## Statements

<!-- Source: go/statement.go, go/internal/roster/statement.go, ts/packages/keywire/src/roster/statement.ts -->

A **statement** is a short message an application has a device sign, such
as an approval of some content, which anyone holding the Network's roster,
or a party outside the Network holding a signer proof (below), can check
was signed by a device standing in the Network. keywire gives it no meaning
beyond its purpose label and its bytes.

### Encoding

A statement is not protobuf; it is a fixed layout, kept byte for byte:

```
version(1) = 0x01 | signer(32) | signature(64) | purpose_len(1) | purpose(purpose_len) | data
```

- Total size 99 to **1186** bytes.
- `signer` is the Ed25519 public key that signed it.
- `purpose` is the application's label for what the statement says: 1 to
  **64** bytes, each one of `a-z`, `0-9`, `.`, `-`, `_` (the grammar of the
  application identifier, identity.md), for example `doc.approve`. It is
  compared byte for byte, and length-prefixed in what is signed so that no
  purpose and data split into another.
- `data` is the rest of the bytes, 0 to **1024**, of any value.
- `signature` is over

  ```
  "<domain> statement v1" | 0x00 | 0x01 | network_id(32) | purpose_len(1) | purpose | data
  ```

  verified as in identity.md, where `network_id` is the Network the verifier
  checks it against and `<domain>` that Network's domain. Neither is
  carried: a statement of one Network or domain fails the signature in any
  other.
- The **statement id** is `SHA-256(statement)`, over all its bytes, for an
  application that refers to one (a receipt, below).

A reader rejects, in this order, with these codes:

| # | Check | Code |
|---|---|---|
| 1 | size outside 99..1186 | `size` |
| 2 | version byte not `0x01` | `version` |
| 3 | `purpose_len` 0 or above 64, or a purpose byte outside its set; when verifying, a purpose not byte for byte the one the verifier expects | `purpose` |
| 4 | data above 1024 bytes | `data` |
| 5 | signer not a valid signing key (identity.md) | `signer_key` |
| 6 | signature invalid | `signature` |
| 7 | a signer proof not taken whole (below) | `proof` |
| 8 | the signer's key named in conflict (below) | `conflict` |
| 9 | the signer's key standing for no one otherwise | `not_signer` |

`Network.VerifyGuestStatement` adds one code between checks 6 and 7:
`untracked`, for a Network the Node keeps no guest roster of (guest.md).

*Why the data itself and not its hash:* a statement then says exactly what
it says to anyone who holds it, with no preimage to fetch, and keywire
chooses no hash for an application's content. Ed25519 hashes its message
twice, so signing an unbounded message would mean holding all of it at
once; at 1024 bytes (PairRequest.data's bound) a statement stays under a
record's 1536. An application stating something larger signs its own
digest of it and names the hash in its purpose (say `doc.approve.sha256`).

### Standing

A statement **verifies against a roster** at `now` when it reads as above
and its signer **stands** in that roster at `now`:

- as an **owner**: an admitted owner (Admission: active, not in NodeID
  conflict, its Noise key not revoked) whose signing key is `signer`; or
- as a **member**: a member admitted but for its expiry (not revoked or
  blocked, not admitted as an owner) whose record is unexpired with **no
  grace**, `expires_ms > now`, as relays and guest admission check it,
  and whose signing key (Admission) is `signer`. The 5-minute grace is for
  connections, whose two ends' clocks differ; a statement is checked
  against one clock, the verifier's, and a lapsed grant signs nothing.

- as a **service**: as a member does, by its service record.

A signing key stands for no one as a statement signer when it is the
signing key of two or more admitted members or services (different Noise
keys), or of one of those and also of any ever-owner, removed or not: a
**conflict**, found over the roster's records, at most 2048. A conflict
touches nothing else: each Noise key is still admitted, and connects.
Since pairing proves possession of a stated key (handshake.md), a conflict
means two devices hold one key, or an application granted one out of band
(`Grant`) without proof; the key then speaks for neither.

Standing is a matter of the roster used, at its `now`; a statement carries
no time. Whatever ends a signer's standing ends **every** statement it
signed, earlier ones included: a revoke (it bars the Noise key, and with
it the key's standing), expiry, an owner-remove that leaves a member no
chain, a member record that drops or replaces the key, a conflict. There is
no trusted time to tell a statement made before a revocation from one made
after; a revoked signer can sign with any date it likes; and a roster keeps
no history of who stood when.

*Informative, recommended:* an application that needs a statement to
outlast its signer's standing anchors it in time itself. The receiver, an
owner Node for example, signs a **receipt** as soon as it has verified the
statement: a statement of its own, with a purpose of the application's and
data holding the statement id and the time it took it. The receipt
verifies as long as its signer stands, and an owner's standing does not
expire. keywire defines no receipt format.

### Signer proof

A **signer proof** lets a party outside the Network, holding only a
NetworkID (and domain) it trusts, verify a statement offline. It is the
signer's credentials (above): for a member, its admitting member record and
the owner-adds from that record's signer to the genesis owner; for an
owner, its owner-add and its chain to genesis. At most **16** records,
under the same depth bound of 8; none when the key does not stand now or
needs more.

A proof verifies a statement at `now` when:

1. the statement reads as above (checks 1 to 6);
2. the proof has 1 to 16 records of at most 1536 bytes each, checked before
   any is parsed, and a fresh roster of the NetworkID and domain accepts
   every one of them in one merge (else `proof`): the chain is anchored at
   the genesis key the NetworkID derives from;
3. the signer stands in that fresh roster at `now`, as above.

`now` is the verifier's own clock, and serves expiry only. A proof shows
that the signer was granted its key, by a chain of owners to genesis, at
some time; it cannot show that no revoke, owner-remove, replacing record or
conflicting member exists, for a party holding only the proof has seen none
of the rest of the roster. An owner's standing does not expire, so a proof
of an owner's statement verifies until the verifier learns otherwise. A
third party trusts a proof's freshness only as far as it trusts whoever
handed it the proof; one that can ask a device of the Network verifies
against that device's roster instead. A Node whose guests are devices of
the Network keeps a **guest roster** of its revokes, owner-adds and
owner-removes, which those devices push to it, and verifies with
`Network.VerifyGuestStatement`, the proof merged into a copy of that
guest roster: a revoke or owner-remove it holds then fails the statement
(guest.md, Guest Network revocations). `VerifyStatementProof` is
stateless.

### API

Go:

```go
const (
	MaxPurpose       = 64
	MaxStatementData = 1024
	MaxStatementSize = 1186
	MaxSignerProof   = 16
)

// Statement is a signed statement, as SignStatement makes it.
type Statement struct {
	Signer    [32]byte
	Purpose   string
	Data      []byte
	Signature [64]byte
}

// StatementError says why a statement did not verify: Code is one of the
// codes above.
type StatementError struct{ Code string }

func SignStatement(s Signer, network NetworkID, purpose string, data []byte, ds ...Domain) (Statement, error)
func ParseStatement(b []byte) (Statement, error)
func (st Statement) Bytes() ([]byte, error)
func (st Statement) ID() ([32]byte, error)

func (r *Roster) VerifyStatement(st Statement, purpose string) (Peer, error)
func (r *Roster) SignerProof(signing [32]byte) [][]byte
func VerifyStatementProof(d Domain, network NetworkID, st Statement, purpose string, proof [][]byte, now time.Time) (Peer, error)
```

- `SignStatement` refuses the zero Signer, a purpose outside its grammar
  and data above 1024 bytes before signing, and copies `data`. As
  elsewhere, omitting `ds` is the default domain.
- `ParseStatement` applies checks 1 to 4 only; it does not verify.
- `Bytes` and `ID` check, before allocating, that the purpose and data
  are within their bounds, since a `Statement` is a value any caller may
  build or change: one out of them fails with a `*StatementError`
  (`purpose` or `data`). `encodeStatement` and `statementId` throw a
  `StatementError` the same way, and also for a signer that is not 32
  bytes (`signer_key`) or a signature that is not 64 (`signature`).
- `VerifyStatement` checks a Statement however it was made (checks 2 to 6
  on its fields, then standing) at the roster's clock and domain, and
  returns the signer's `Peer`: its Noise key, role, name, and Node for an
  owner. `purpose` is the one the caller acts on: a statement of any other
  fails `purpose` at check 3, before its signer or signature is looked at,
  so a statement made for one purpose is never taken for another.
  `st.Purpose` stays readable, for a caller that dispatches on it first;
  it then passes the purpose it chose. `VerifyStatementProof` takes
  `purpose` the same way.
- `SignerProof` gives the proof of the key, or nil when it does not stand
  now; it allocates only the result. `VerifyStatementProof` builds its fresh
  roster from the proof alone and keeps nothing; the zero Domain is
  `keywire`.
- A device signs with its `Config.Signer` (nodekit: `Identity.Signer()`),
  the key it stated when it paired (handshake.md). nodekit's `Member`
  has `Signer()` and `SignStatement(purpose, data)`.

TypeScript mirrors it, with the same bounds and codes:

```ts
interface Signer { readonly publicKey: Uint8Array; sign(message: Uint8Array): Promise<Uint8Array> }
function seedSigner(seed: Uint8Array): Signer;
type Statement = { signer: Uint8Array; purpose: string; data: Uint8Array; signature: Uint8Array };
function signStatement(s: Signer, network: Uint8Array, purpose: string, data: Uint8Array, domain?: string): Promise<Statement>;
function parseStatement(b: Uint8Array): Statement;
function encodeStatement(st: Statement): Uint8Array;
function statementId(st: Statement): Uint8Array;
// Roster
verifyStatement(st: Statement, purpose: string, nowMs: number): { role: Role; noiseKey: Uint8Array; name: string; node?: Uint8Array };
signerProof(signingKey: Uint8Array, nowMs: number): Uint8Array[];
function verifyStatementProof(network: Uint8Array, st: Statement, purpose: string, proof: Uint8Array[], nowMs: number, domain?: string): { role: Role; noiseKey: Uint8Array; name: string; node?: Uint8Array };
```

Failures throw a `StatementError` whose `code` is the code, as Go's
`*StatementError` (`KeywireError`'s codes are those of Go's sentinel
errors, which statements have none of). A TypeScript device is a
member, so it can sign. Signing and verifying use `@noble/curves`'
`ed25519`, never WebCrypto's Ed25519, which not
every runtime has; `seedSigner` holds a 32-byte seed. `PairOptions.signer`
states its key when it pairs (handshake.md). `pairDevice` with
`signing: true` draws a seed and keeps it with the device
(`StoredDevice.signer`), sealed exactly as the device keypair is
(`SealedKeypair`: `raw-v1`, or `wrapped-v1` under the same wrapping
key); `KeptDevice.signer()` opens it, and
`KeptDevice.signStatement(purpose, data)` signs with it.

### Tests

- Go↔TS vectors, `testdata/vectors/statement/statements.json`: statements
  from fixed seeds (bytes, id, signature); every reader code; verification
  against fixed rosters and fixed proofs at a fixed `now`, with the
  expected signer or code.
- Records: in `roster/envelopes.json`, a member record with a signing key
  accepted, with a 31-byte or small-order key refused `key`, and the
  fullest member record of 578 bytes; in `roster/merge.json`, the signing
  key taken from the highest member record only (a lower record's key not
  counting), and none for a Noise key admitted as an owner.
- Conflicts: two admitted members with one key, and a member with an
  ever-owner's key (active, then removed), standing for no one while each
  Noise key stays admitted and connects; the conflict ending when one
  member expires or is revoked.
- Invalidation: a statement verifying, then failing `not_signer` after a
  revoke, after expiry (at `expires_ms` exactly, against a roster and
  against a proof alike, with no grace), after an owner-remove leaving the member
  no chain, and after a record dropping or replacing the key.
- Purpose: a valid statement verified with another expected purpose
  failing `purpose`, also when its signature is invalid or its signer
  stands for no one (the purpose is checked first).
- Proofs: `SignerProof` of a member and of an owner verified by
  `VerifyStatementProof` with no roster; refused `proof` with a byte of a
  record flipped, a link of the chain removed, records of another Network
  or domain, 17 records, or a record of 1537 bytes; `not_signer` for a
  statement of another key and for a member expired at the verifier's
  `now`; nil for a key that does not stand.
- Renewal: nodekit's `Renewal` and the re-signing before an owner-remove
  keeping the key; a `GrantMember` without `Signing` dropping it.
- Pairing: as handshake.md lists.

## Roster sync (service 1)

<!-- Source: go/roster_sync.go, go/roster_sync_frame.go, go/roster_sync_state.go, go/roster_sync_apply.go, go/roster_sync_trigger.go, go/roster_revoke.go, go/internal/roster/digest.go, proto/keywire/v1/sync.proto -->

Roster sync runs on a mux stream of service 1 (mux.md) on any connection
between two roster devices (never a guest or relay connection; a Network
guest instead pushes its revocation set to the Node on service 8,
guest.md). Each
message is framed as

```
length(4, big-endian) | protobuf message(length)
```

with `length` at most **65536**; a longer length aborts the exchange.

A **summary** (`RosterSummary`) lists, for each ever-owner that signed a
retained record, `SignerDigest{signer, max_seq, digest}`, where `max_seq` is
the highest seq of that signer's retained records and `digest` is
`SHA-256(id_1 | id_2 | ...)` over the ids of the signer's retained records
in ascending order. A reader refuses more than **32** signers.

The retained records that services sign, their node records, are summarised
apart, in `RosterSummary.service_digests`: **2048** bytes, 64 digests of 32
bytes, the `i`th `SHA-256(id_1 | id_2 | ...)` over the ids, ascending, of
such records whose signer's first byte is `i` modulo 64, or 32 zero bytes if
there are none. With no such record at all the field is absent; a reader
refuses one of another length, or all zero.

A side sends `service_digests`, and the records services sign, only on a
connection with feature bit 3 (compression.md, Features). On any other it
refuses a summary with the field, aborting the exchange, and what owners
sign, revokes included, is synced all the same.

Records travel as `RosterRecords` batches: the sender puts at most **60**
envelopes in a batch (fewer if the batch would exceed 65536 bytes) and sets
`more` on every batch but the last; an empty transfer is one batch with no
records and `more` unset. A reader refuses more than **2048** records in
one transfer. The records sent are all retained records of every local
ever-owner whose `(signer, max_seq, digest)` does not appear exactly in the
peer's summary and, with feature bit 3, those services signed whose digest
of the 64 differs from the peer's, an absent field counting as all zero.

| Step | Opener | Responder |
|---|---|---|
| 1 | send own summary | read summary |
| 2 | read records | send differing records |
| 3 | read summary | send own summary |
| 4 | send differing records | read records |
| 5 | close write side, then read: the peer MUST close too, with no further bytes | same |

The records received are merged together: an owner's removal comes with a
copy of each grant carried over, and they may fit only as the removal drops
the grants themselves. If that passes a limit, they are merged in batches of
512, each of one part only: the owner-adds first, then the owner-removes and
genesis-retires, then the revokes, and last the rest, so that members,
services, node records and names past a limit hold off no record that takes
a key away. The inputs rejected in the first pass are merged once more in the
same order (their signer's owner-add may have come in a later batch, or an
owner-remove made room). Each batch is still taken whole or not at all, so
these may be held off: revokes, where with those held they are more than
512; and what an owner signed whose owner-add comes in one batch with more
owner-adds than the 32 owners allow, or that gives standing back to more
members or services than there is room for. The
application is told of the roster once, after all of them. The exchange is
bounded by **10 s**; on any error or timeout a side resets the stream with
code 0. A device runs at most **2** exchanges per connection; it resets
further incoming sync streams with code 0.

*Informative:* between a device that reads genesis-retires and one that
does not, the digests of the genesis signer and of each genesis-retire's
signer never match, as each keeps records the other drops or refuses;
every exchange sends those signers' records again, a bounded amount that
changes nothing and so triggers no further exchange.

*Informative:* a refused batch is not split to take what of it fits. Which of
its records did would hang on their order, and the one that matters could
still be left out: only room for it helps. It would also let a peer make a
device merge, and verify, the same records thousands of times.

*Informative:* a device of version 0.10.0 or earlier keeps, of a key's
revokes, the one of the lowest record id. Between it and a later one, the
digests of the signers of two revokes of one key may never match while both
revokes are held: every exchange sends those signers' records again, which
likewise changes neither roster. Where the earlier device drops a revoke
that the later one holds, the next exchange gives it back.

*Informative:* among earlier devices, one may take and drop a revoke in turn,
each time opening further exchanges and storing its roster. The later devices
hold theirs throughout, and never admit the revoked key. It happens in two
cases:

- The clocks of the earlier devices differ, and a member record of the key,
  or the older of its revokes, reaches the end of its retention. It lasts no
  longer than the clocks differ.
- The genesis owner is retired, and a device of version 0.9.0 to 0.10.0 is
  connected with one of 0.8.0 or earlier, which refuses genesis-retires, and
  with another that holds the latest revoke: a later device, or an earlier one
  not itself connected with the device of 0.8.0 or earlier. The device of 0.8.0
  or earlier keeps a member record of the key signed by the genesis owner, and
  with it an older revoke of the key past its 60 days. The one of 0.9.0 to
  0.10.0 drops that member record, takes the older revoke in place of the
  latest for its lower record id, drops it as expired, and takes the latest
  again from the other device. It ends when the device of 0.8.0 or earlier
  drops the member record, at the latest 38 days after the `seq` of the last
  such record it takes: a lifetime of 31 days and a retention of 7. It ends at
  once when all devices of 0.8.0 or earlier, or all of 0.9.0 to 0.10.0, are
  updated, which should be done soon.

When a device opens an exchange (informative but expected by peers):

- the dialer of a connection, once established;
- on every connection, **500 ms** after the roster last changed;
- between two owners, every **10 min**.

### Revocation on a live connection

<!-- Source: go/network.go (rosterChanged, readmit), go/roster_revoke.go, go/internal/mux/service.go (RestrictToRoster) -->

When the roster stops admitting the peer of a connection on which it had
been admitted, a device:

1. resets every open stream with code 1 (refused) and refuses every new
   stream except service 1;
2. opens one roster sync as opener, so the peer learns why;
3. closes the connection after that exchange, or after **2 s** at most.

A device checks this on every roster change and, as a member's grant lapses
without any record changing, at least every **60 s**.

<!-- Source: go/roster.go (Apply, Watch), go/roster_grant.go (Grant), go/roster_sync_apply.go (applySyncRecords), go/network.go (rosterChanged, readmit, track, checkAdmission), go/roster_revoke.go (revoke, onRevoke), go/forward_relay.go (serveForward, forwardLegs), go/peer.go (inbox.push, peerConnLocked), go/network_presence.go (Connected, Peers, Watch), go/extension.go (extensionTable, connectExtensions, startExtension), go/internal/mux/service.go (RestrictToRoster) -->

*Informative (Go).* Steps 1 and 2 above, and the peer going offline, are
done before the roster change returns. A Network watches its Roster, and
the Roster calls its watchers in the goroutine that made the change, before
`Roster.Grant` or `Roster.Apply` returns, and before roster sync's merge
does. So once such a call returns having taken a revocation, or any change
that leaves a connected member no longer admitted (an owner-remove, a
replacing record, a conflict), then on every Network using that Roster, for
each connection on which the member had been admitted:

- every stream of the connection has failed: reads and writes return a
  reset with code 1, including a write waiting for flow-control credit and
  the reads and writes of extension handlers, and what was buffered either
  way is discarded;
- what this device forwards for the member, as a Node, has failed on both
  legs, even a forward still being set up: the stream on the member's
  connection and the one on the other end's; a forward one of whose ends
  is being revoked is refused;
- no new stream but roster sync is accepted, and nothing more is delivered
  on the connection: `AcceptStream` returns none of its streams, queued
  ones included; no further extension `Connected` or `Serve` call is let
  through for it, so that extensions not yet told of it never are, even
  when an earlier one's `Connected` made the revocation. A call let
  through just before the revocation may begin just after it; like calls
  already running, it finds the connection's streams failed and nothing
  more delivered. `Ended` still comes, once, to those told, as it closes;
- the member is offline through that connection: `Connected` is false once
  no other admitted connection to the key remains, which is none when the
  member itself is revoked, since every connection to the key is checked;
  `Peers` and `Path` leave it out; new streams, forwards and dials take
  other connections; and the watchers of `Watch` have been told;
- the connection itself closes within **2 s**, after the last roster sync
  that tells the peer.

This holds whichever check began the revocation: a Grant or Apply whose
own check finds another, such as the periodic one, already revoking the
connection returns only once that one has done the above. None of it
waits on the peer.

A connection whose handshake was in progress as the change came is checked
again once the Network registers it: one accepted is closed, and one dialed
is revoked as above if its peer was admitted as the handshake ended or its
key is now revoked. A dialed peer the roster never admitted, such as a Node
being joined, stays connected through roster changes until the roster
revokes its key, which revokes the connection as above.

A grant that merely lapses changes no record: it is found by the periodic
check (at least every 60 s), and the same then holds from that check on,
not from any call.
