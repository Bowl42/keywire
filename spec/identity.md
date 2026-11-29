# Identity

## Keys

<!-- Source: go/keys.go, go/signer.go, go/internal/noise/noise.go, go/internal/roster/verify.go, go/internal/roster/sign.go -->

| Key | Algorithm | Size | Held by | Used for |
|---|---|---|---|---|
| Noise static key | X25519 | 32-byte private, 32-byte public | every device, every relay | Noise handshakes; a device *is* its static public key on the wire |
| Signing key | Ed25519 (RFC 8032), from a 32-byte seed | 32-byte public | owners (Nodes); members that state one when they pair | owners: roster records and tokens; owners and members: statements (roster.md) |
| Invite key | Ed25519 | 32-byte public | the holder of an invite | redeeming one invite (guest.md) |

A Noise public key named as the subject of a roster record MUST NOT be all
zero. Any X25519 operation whose output is all zero (a low-order peer key)
MUST abort the handshake.

### Valid signing keys

An Ed25519 public key (signer, record subject, invite key, statement signer) is valid when:

1. its encoding with the top bit of byte 31 cleared, read as a little-endian
   integer `y`, is less than `p = 2^255 - 19`; and
2. it is none of these ten small-order encodings (hex):

```
0100000000000000000000000000000000000000000000000000000000000000
0100000000000000000000000000000000000000000000000000000000000080
ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
0000000000000000000000000000000000000000000000000000000000000000
0000000000000000000000000000000000000000000000000000000000000080
26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05
26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85
c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a
c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa
```

### Signature verification

A signature `R(32) | S(32)` by key `A` over message `M` is valid when:

1. `A` is a valid signing key (above) and decodes to a curve point;
2. `S`, little-endian, is less than
   `L = 2^252 + 27742317777372353535851937790883648493`;
3. with `k = SHA-512(R | A | M) mod L`, the encoding of `[S]B - [k]A`
   equals `R` byte for byte (the cofactorless equation; a non-canonical `R`
   therefore fails).

This is what Go's `crypto/ed25519.Verify` does after the two checks above;
the TypeScript implementation evaluates the same equation explicitly.

## NetworkID

<!-- Source: go/internal/roster/envelope.go (NetworkID) -->

A Network is named by its genesis owner's signing key:

```
NetworkID = SHA-256("<domain> network v1" | 0x00 | genesis_signing_key(32))
```

The application supplies one signature `domain` for all network IDs, roster
records, tokens, statements, signing key proofs and invite proofs (including the `"<domain> invite relay v1"`
relay proof). Omission uses `keywire`.
An explicitly supplied string must contain 1 to 64 bytes, each in printable
ASCII `0x21` through `0x7e`: no spaces, NUL, controls or non-ASCII characters.
The domain is case-sensitive and used verbatim, with no normalization.
It is configuration, not a field accepted from an untrusted signed envelope.
All peers and relays verifying these messages must configure the same domain.
A domain is independent of the application identifier in the Noise prologue
and of the other transport constants, which no domain changes.

Go constructs a validated `Domain` with `NewDomain(string) (Domain, error)`;
its zero value means `keywire`. Set `Config.Domain` and `RelayConfig.Domain`,
and pass the same value as the optional final argument to `GenesisNetwork`,
`OpenRoster`, `VerifyToken`, `SignStatement`, `DialAnonymous`, and `DialAnonymousRelay`;
`VerifyStatementProof` takes it as its first argument.
Standalone functions accept at most one domain. `Roster.Domain()` reports the
retained value; `New` rejects a roster/configuration domain mismatch.
Nodekit's `Open`, `OpenMember`, `NewIdentity` and `Identity.Genesis` accept the
same optional final argument; `JoinOptions.Domain` covers joining. Nodekit
returns configurations carrying the roster's domain. Reopening stored keys
and records requires the caller to supply the domain again. `discovery.Options.Domain` selects the namespace for discovery proofs.

TypeScript accepts optional `domain: string` in Client, dial/pair/guest,
relay, discovery and nodekit pairing options. `networkID(key, domain?)`,
`Roster.open(network, records, nowMs, domain?)` and
`verifyToken(token, network, nowMs, domain?)`, `signStatement(..., domain?)` and
`verifyStatementProof(..., nowMs, domain?)` use the same input.
`KeptDevice.open(store, nowMs?, domain?)`, `of(..., nowMs, domain?)` and
`from(..., nowMs, domain?)` retain it in their roster; the device's Client
inherits it. Explicit empty strings are rejected. `resolveDomain` validates
an input, defaulting only an omitted value to `keywire`.

32 bytes. Vector: `testdata/vectors/roster/network_id.json`.

## NodeID

<!-- Source: go/keys.go, go/roster_grant.go (newNode), go/internal/roster/scan.go -->

A NodeID is 16 bytes naming an owner Node within its Network, independent of
its keys. The owner that signs an owner-add record draws it at random; it
MUST NOT be all zero and SHOULD differ from every current owner's. It stays
the Node's name when its keys are replaced. Two active owners with one
NodeID are both refused admission until one is removed (roster.md). It
appears in owner-add records, tokens (`node_id`), forward requests and relay
registrations.

## Roles

<!-- Source: go/roster.go, go/guest.go -->

| Value | Role | Meaning |
|---|---|---|
| 1 | member | admitted by an unexpired member record |
| 2 | owner | a Node made owner by an owner-add; may sign records |
| 3 | guest | admitted to one Node by a token; never in the roster (guest.md) |

Role values are local; they are not sent on the wire.

## Application identifier

<!-- Source: go/app.go -->

Every handshake between devices binds an application identifier (`app`),
so devices of different applications never complete one even with the same
keys. It is 1 to 64 bytes, each one of `a-z`, `0-9`, `.`, `-`, `_` (for
example `example.chat`). It is chosen by the application; keywire defines
none. Relay handshakes bind no application identifier.

## Names

<!-- Source: go/internal/roster/scan.go (validName) -->

- **Name** (record `name`, `PairRequest.name`): 1 to 64
  bytes of valid UTF-8 with no code point of the general categories Cc, Cf,
  Zl or Zp (controls, format characters such as bidi overrides and the byte
  order mark, line and paragraph separators), and no White_Space code point
  first or last. Vectors: `testdata/vectors/roster/names.json`.

## Domain-separation strings

<!-- Source: go/internal/roster/envelope.go, go/internal/guest/token.go, go/guest_accept.go, go/guest_relay.go, go/pair_code.go, go/pair_handshake.go, go/handshake.go, go/internal/wspath/wspath.go, go/rtc_dial.go, go/rtc_portmap.go -->

Every input below is the exact byte sequence; `0x00` appears only where
written.

| Use | Bytes | Spec |
|---|---|---|
| NetworkID | `"<domain> network v1" 0x00 \| genesis_key(32)`, SHA-256 | above |
| Roster record signature | `"<domain> roster v1" 0x00 \| 0x01 \| network_id(32) \| payload` | roster.md |
| Token signature | `"<domain> token v1" 0x00 \| 0x01 \| network_id(32) \| payload` | guest.md |
| Statement signature | `"<domain> statement v1" 0x00 \| 0x01 \| network_id(32) \| purpose_len(1) \| purpose \| data` | roster.md |
| Signing key proof at pairing | `"<domain> signing key v1" 0x00 \| binding(32) \| noise_key(32)` | handshake.md |
| Invite redemption on a guest connection | `"<domain> invite v1" 0x00 \| handshake_hash(32) \| grantee_id(32)` | guest.md |
| Invite redemption at a relay | `"<domain> invite relay v1" 0x00 \| binding(32) \| grantee_id(32)` | relay.md |
| Pairing code | `"keywire pairing code v1" 0x00 \| handshake_hash(32)`, SHA-256 | handshake.md |
| State command digest | `"keywire state command" 0x00 \| ...`, SHA-256 | state.md |
| State shared entry hash | `"keywire state entry" 0x00 \| ...`, SHA-256 | state.md |
| State shared id bucket | `"keywire state id" 0x00 \| ...`, SHA-256 | state.md |
| Noise prologue prefix | `"keywire" 0x00` | handshake.md |
| WebSocket subprotocol | `keywire.v1` | paths.md |
| WebRTC data channel label | `keywire` | paths.md |
| Port-mapped ICE candidate foundation | `keywiremap` | paths.md |
