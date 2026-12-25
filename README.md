# keywire

> These names start with the first release after 0.9.2. Up to 0.9.2 the Go
> modules are `github.com/Bowl42/keywire/...` and the npm packages
> `@bowl42/keywire` and `@bowl42/keywire-relay-cloudflare`; until then, use
> 0.9.2 under those. The [changelog](CHANGELOG.md) says what to change.

End-to-end encrypted transport between your own devices. Keys are identity:
no accounts, no required server; direct paths first, relay as fallback.

Status: first release. The Go and TypeScript implementations build and pass
their tests, including interop between the two. The API is not yet stable,
and keywire has not had an independent security audit (see
[SECURITY.md](SECURITY.md)).

## What it does

- **Identity**: each device holds a Noise (X25519) key. Owners also hold an
  Ed25519 key that signs for the Network, which is named by its first
  owner's signing key; a member device may hold one too, bound to it in
  the roster.
- **Membership**: owners sign roster records (members, revocations, expiry)
  that devices exchange and merge into the same state.
- **Statements**: owners and members with a signing key sign statements
  for an application purpose, which any device verifies against its roster
  and a third party outside the Network verifies offline from a small
  proof. A signer's statements stop verifying once the verifier's roster
  holds its revocation or its expiry passes; an offline proof cannot show
  that no revocation exists.
- **Pairing**: a new device joins with an invite secret and a code both
  sides show, or knocks and waits for a person to let it in.
- **Channels**: Noise IK between members, XXpsk3 while pairing, multiplexed
  into streams with bounded windows and queues.
- **Compression** (optional, per stream): an application asks for a
  stream to be compressed; both sides state support in the handshake, and
  devices without it keep working uncompressed. Each stream direction is
  a DEFLATE context of its own; a lone write is a block of its own, sent
  at once, and a burst of writes goes in blocks of up to 64 KiB, encoded
  beside the application and the connection. Over a connection the
  handshake establishes as end-to-end loopback, a device does not
  compress by default (modes auto, off, force). keywire's own control
  traffic is never compressed. In TypeScript the codec is a
  separate entry point (`keywire/compress`) the application registers, so
  bundles that do not use it carry none of it.
- **Paths**: WebSocket to a LAN or public address, WebRTC with hole punching
  and router port mapping, raced against each other; a relay when nothing
  direct works.
- **Node kit**: identity and roster kept on disk or in IndexedDB, joining a
  Network as a Node or a member, a member running as itself and told of
  its standing, people answering pairings, members renewed, a Node's own record
  published, its relay list, LAN discovery over multicast DNS, and network
  change notifications (`go/nodekit`, `keywire/nodekit`).
- **State** (optional): application data kept in step between a
  Network's devices, on one extension service. A collection is either
  owned, served by one Node and changed only by commands it runs once
  each, with logs, queries, blobs and channels beside it; or shared, held
  whole by every participant, where the latest write wins. Every size is
  the application's; only applications that import it carry it
  (`go/state`, `keywire/state`). A Go store may hand command handlers its
  own transaction, so an application's records commit with the state;
  `go/state/sqlitestore`, a module of its own, keeps it in a SQLite
  database the application shares. Blobs stream in verified chunks and
  resume where a cut left them, in memory bounded by the chunk size.
- **Discovery** (optional): a Node lists itself at a relay, so a web page
  finds it by a short reach code or as a Node on the same network, then
  pairs with it (`go/discovery`, `keywire/discovery`).
- **Extensions**: services 16 to 255 are kept for protocols of your own on
  the connections between a Network's devices (`Config.Extensions` in Go,
  `ClientOptions.extensions` in TypeScript), and, for an extension that
  opts in (`Extension.Guests`), on a Node's connections to guests with a
  share.
- **Guests**: a device outside the Network connects to one Node with a
  signed share or invite. A member of another Network brings its own
  Network's revocations, so the Node refuses, and drops, a device that
  Network revoked.

## Install

Go (1.27 or later):

```sh
go get github.com/openvandra/keywire/go@latest
go get github.com/openvandra/keywire/go/state/sqlitestore@latest   # optional SQLite store
```

TypeScript, from npm:

```sh
npm install @openvandra/keywire
npm install @openvandra/keywire-relay-cloudflare   # optional: the relay as a Cloudflare Worker
```

## Try it

Two devices pair and chat, directly when they can reach each other and
through a relay when not:

```sh
cd go
go run ./examples/chat host                 # prints an invite
go run ./examples/chat join <invite>        # on another device
```

Both show a code; the host types `y` if it matches. The host takes
`-relay wss://...` to register at a relay too, through which a device that
cannot reach the host directly joins, with this example or
[`ts/examples/chat`](ts/examples/chat/).

## Applications

Every application passes its own identifier (`App` in Go, `app` in
TypeScript): 1 to 64 bytes of `a-z`, `0-9`, `.`, `-`, `_`. Handshakes between
devices bind it, so devices of different applications never connect. Relays
carry no application identifier, so one relay serves every application.

## Layout

| Path | What |
|---|---|
| `spec/` | Protocol specification, for writing another implementation |
| `proto/` | Wire messages, shared by every implementation |
| `testdata/vectors/` | Test vectors every implementation must pass |
| `go/` | Go implementation, `github.com/openvandra/keywire/go`, package `keywire` |
| `go/nodekit/` | Node kit: storage, joining as a Node or member, standing, pairings, renewal, `lan/`, `netwatch/` |
| `go/state/`, `go/state/sqlitestore/` | State (optional) and its SQLite store, a module of its own |
| `go/discovery/` | Discovery client (optional) |
| `go/cmd/keywire-relay/` | Relay server |
| `go/cmd/keywire-peer/` | Peer the interop tests run against; see `interop/` |
| `ts/packages/keywire/` | TypeScript implementation, package `keywire`; `keywire/relay-server` runs a relay |
| `ts/packages/relay-cloudflare/` | Relay as a Cloudflare Worker, deployable as is or from an application's own Worker |
| `deploy/relay/` | Relay in Docker behind Caddy |
| `go/examples/chat/`, `ts/examples/chat/` | Chat between paired devices |

```go
import "github.com/openvandra/keywire/go" // package keywire
```

```ts
import { Client, pair } from "@openvandra/keywire";
```

## Running a relay

Devices fall back to a relay when no direct path works. Run one of:

- `go install github.com/openvandra/keywire/go/cmd/keywire-relay@latest`
- [`deploy/relay/`](deploy/relay/): Docker Compose with Caddy for TLS
- [`ts/packages/relay-cloudflare/`](ts/packages/relay-cloudflare/): a
  Cloudflare Worker, on the free plan

The relay sees only encrypted streams and admits only devices that prove
they belong to a Network it serves.

## Performance of compression

Synthetic data, each message its own block, flushed at once
(`go test -bench . ./internal/compress` and `-bench Compressed` in `go/`;
`pnpm perf` in `ts/packages/keywire`). Go and TypeScript share one
encoder, byte for byte (`testdata/vectors/compress/encode.json`):

| Messages | Ratio | Each message alone | Go encode | Go decode |
|---|---|---|---|---|
| JSON log, ~130 B | 4.8x | 1.2x | 1.5 µs/msg | 0.25 µs/msg |
| JSON, 4 KiB | 7.1x | 5.5x | 175 MB/s | 543 MB/s |
| protobuf-like, ~38 B | 2.4x | 0.9x | 1.0 µs/msg | 0.15 µs/msg |

A burst goes in blocks of up to 64 KiB, and a block of 32 KiB or more
whose credit is there at once is made with the encoder's greedy fast
path. 22 MB of 1 KiB JSON records written one by one over a loopback
connection, compressed (`-bench CompressedBurst`, `pnpm perf`):

| | Go to Go | Go to TypeScript | TypeScript to Go |
|---|---|---|---|
| uncompressed | 21 ms | 14 ms (Node), 47-59 ms (Chromium) | 27-30 ms (Node), 55-61 ms (Chromium) |
| compressed, keywire's encoders, one in Go | 132 ms | 147 ms (Node), 160 ms (Chromium) | 310 ms (Node), 215 ms (Chromium) |
| compressed, two encoders in Go, zlib-rs WebAssembly in TypeScript | 76-81 ms | 73-75 ms (Node), 78-82 ms (Chromium) | 151-155 ms (Node), 151-162 ms (Chromium) |
| wire / data | 0.29 | 0.29 | 0.29 |

One encoder limits a compressed burst: about 180 MB/s for these records
in Go, with keywire's own encoder; in TypeScript, zlib-rs built to
WebAssembly (where WebAssembly runs; keywire's JS encoder otherwise)
encodes at 260 to 330 MB/s and decodes at about 800 MB/s. Go makes a
burst's blocks two at a time where the connection's memory bound has room
for a second encoder, one per connection, at no cost in ratio; then the
receiver limits it, decoding in order: about 70 ms for these 22 MB in Go.
Going to TypeScript, Go's encoders limit it.

A stream direction that compresses holds an encoder of about 180 KiB
while it writes, and keeps 32 KiB of context when its encoder goes to
another stream under the connection's memory bound
(`Limits.CompressionMemory`, 4 MiB by default) or after a second without
writing; taking one back costs about 25 µs, once a burst, and nothing in
ratio. Twenty streams writing in bursts hold 640 KiB once idle, against
3.7 MiB with live encoders. A decoding direction holds 32 KiB
between blocks. Decoding small blocks is slowest in Firefox (about
16 MB/s, against 69 to 84 MB/s in Node, Chromium and WebKit), which
appears to be the cost of a Promise per read.

## Development

Needs Go 1.27, Node 24 with pnpm, rustup, buf and golangci-lint. See
[CONTRIBUTING.md](CONTRIBUTING.md) for the rules a change follows.

```sh
cd ts && pnpm install && pnpm --filter @openvandra/keywire exec playwright install
make check   # names, generated code, lint, tests
make build   # the zlib WebAssembly module, then the TypeScript packages
make gen     # regenerate Go and TypeScript code from proto/
make test    # Go; TypeScript in Node, Chromium, WebKit, Firefox; examples
make fuzz    # every Go fuzz target, FUZZTIME (default 20s) each
```

`make names` checks that no file names a product built on keywire; the names
come from `.forbidden-names` (never committed) or `KEYWIRE_FORBIDDEN_NAMES`,
and the step is skipped by CI, which runs the rest of `make check`.

The zlib WebAssembly module keywire/compress inlines is built from
`ts/packages/keywire/wasm` by `make wasm` (rustup installs the Rust
toolchain `rust-toolchain.toml` pins), never committed; a build whose bytes
differ from the committed `zlib-wasm.sha256` fails. Every target that
compiles the TypeScript builds it first.

Playwright is pinned to 1.64.1: with 1.65.1, WebKit hangs on IndexedDB under
macOS 27.

## License

MIT

For Go dials to endpoints received from untrusted peers, attach an optional
connect-time policy to the dial context:

```go
ctx = dialpolicy.WithPolicy(ctx, dialpolicy.Public(func(at netip.AddrPort) bool {
    return trustedLAN.Contains(at.Addr())
}))
```

Import `github.com/openvandra/keywire/go/dialpolicy` and `net/netip`; `trustedLAN`
is a caller-chosen `netip.Prefix`. Pass this context to direct, guest, relay,
pairing and discovery operations. Without a policy, local destinations remain
allowed. Go WebSocket redirects are always refused. See
[the outbound policy specification](spec/paths.md#outbound-dial-policy-go) for
proxy behavior, custom transport restrictions and TypeScript limitations.

Set `Config.DialPolicy` to retain the policy on a Network's automatic
WebSocket reconnects. Context and config policies both apply when supplied.
