# Interop

Every implementation must interoperate with every other. Three things check
that:

1. **Test vectors** in [`testdata/vectors/`](../testdata/vectors/): fixed
   inputs and the exact bytes they must produce (Noise handshakes, roster
   records, guest tokens, pairing codes). Each implementation's own tests
   read them.
2. **A peer** each implementation provides, which the other
   implementations' tests connect to. The contract is below; the Go one is
   [`go/cmd/keywire-peer`](../go/cmd/keywire-peer/).
3. **The examples**, run against each other by
   [`scripts/test-examples.sh`](../scripts/test-examples.sh).

## Running the tests against another peer

The TypeScript tests (`ts/packages/keywire`, interop) and the Cloudflare
relay's tests (`ts/packages/relay-cloudflare`) build and start the Go peer.
Set `KEYWIRE_PEER` to the path of another implementation's peer executable
to run them against that instead:

```sh
KEYWIRE_PEER=/path/to/peer make test-ts
```

## Peer contract

The peer is a command that runs Nodes on loopback, prints one line of JSON
to standard output once they are ready, and serves until killed. Logs go to
standard error.

All Nodes use the application identifier `interop`.

### Flags

| Flag | Value | Meaning |
|---|---|---|
| `-allow` | 64 hex | X25519 public key of a client the echo Node admits as a member |
| `-invite` | 64 hex | Pairing secret the echo Node and the forward target accept, any number of times |
| `-rtc-loopback` | boolean | Include loopback candidates in the echo Node’s WebRTC ICE gathering; use host candidates only, without external STUN |
| `-relay` | URL | Another relay the forward target registers at, besides its own |
| `-guest` | 64 hex | X25519 key of an anonymous guest for which the forward target signs a share |

### Nodes

- **Echo Node**: the first owner of a new Network. Its roster admits the
  `-allow` client as a member. It serves a State: owned collections,
  logs, blobs, a query, a channel and commands, and the shared collection
  `shared`, starting empty, under the default limits but for MaxValue
  262144 and MaxBytes 4194304, which it syncs with every admitted device.
  Its query, channel and command named `admitted` take payloads of at
  most 16 bytes, admitted by one Admit that refuses a declared length of
  13 with `over_quota` and the message `declared 13`; the query
  `admissions` answers that Admit's admissions, releases and declared
  bytes held, as `admitted released held` in decimal. It answers WebRTC
  service-7 upgrades from admitted clients; `-rtc-loopback` also enables
  loopback ICE candidates for same-host interoperability tests.
- **Fresh echo Node**: the same key, served at another URL, with a roster
  holding only the records that existed before the forward target was
  added.
- **Forward target**: a second owner, reachable by clients only through the
  echo Node (forwarding) or through its relays. It registers at the peer's
  own relay and at `-relay`. It takes knocks, through its relays too,
  that bring no data or the data `interop data`, and admits the holder of
  the share it signs for `-guest`, with the grant `echo`. Its extension on
  service 17 serves guests: it answers a guest's stream with the grant,
  `: ` and what the stream brought, and opens a stream of service 17 to
  each guest connection, on which it writes `hello guest` and closes it.

- **Revocation Node**: the first owner of a Network of its own, serving
  Network guests with a memory guest roster store. A guest of any Network
  redeems `revocationInvite` (with the key of `revocationInviteSeed`) on a
  connection without a share for a share of its own Network, which the
  Node admits; on its connections with that share, the guest pushes its
  Network's revocations (spec/guest.md).

Each Node echoes every stream a client opens, and opens one stream of its
own on each connection, on which it writes `hello from node` and closes
it; the echo Node writes a device that paired with it the pairing code
instead.

### Member

- **Go member**: a member of the Network, granted before the forward target
  was added, connected to the echo Node (which holds that connection before
  the peer reports ready) and kept connected to the Network's Nodes. It is
  served at `memberURL` too. It echoes every stream a device opens to it,
  such as through the echo Node by its key, but a stream that starts with
  `call back`: on that one it writes `ok` and closes it, waits until it has
  no connection left to that device, then opens a stream to it by key
  (which the echo Node forwards), writes `hello from member` and closes it.

### Output

One JSON object, keys as follows; keys and ids are lowercase hex.

| Key | Value |
|---|---|
| `url` | `ws://` URL of the echo Node |
| `freshURL` | `ws://` URL of the fresh echo Node |
| `key` | echo Node's X25519 public key |
| `network` | the Network's id |
| `forwardKey` | forward target's X25519 public key |
| `forwardNode` | forward target's Node id |
| `relayURL` | `ws://` URL of the peer's own relay |
| `clientCredentials` | the `-allow` client's roster records, comma separated |
| `courierRecord` | a valid roster record the echo Node does not hold |
| `guestShare` | with `-guest`: the share the forward target signed |
| `memberKey` | Go member's X25519 public key |
| `memberURL` | `ws://` URL of the Go member |
| `revocationURL` | `ws://` URL of the revocation Node |
| `revocationKey` | revocation Node's X25519 public key |
| `revocationNetwork` | the revocation Node's Network id |
| `revocationInvite` | an invite of the revocation Node |
| `revocationInviteSeed` | the seed of that invite's key |
