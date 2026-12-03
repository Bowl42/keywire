# keywire for Rust

A third implementation of the protocol in `../spec/`, interoperating with
the Go reference (`../go/`) and the TypeScript one (`../ts/`). Where the
spec and the Go code disagree, the Go code wins and the spec is fixed.

## Rules

- Everything `../AGENTS.md` says applies here.
- Every message from a peer is decoded with `proto::decode` (or
  `proto::Closed`), never `prost::Message::decode` directly.
- Every buffer and queue is bounded; limits are fixed before allocation,
  checked before reading a length's worth of bytes.
- No `unsafe` (the crate forbids it). No `unwrap`/`expect` on anything a
  peer controls.
- Limits and timeouts are caller parameters with the Go defaults.
- Each module ports its Go counterpart; its tests read the shared vectors in
  `../testdata/vectors/` and port the Go tests that pin behaviour, each
  failing without the code it checks.
- `make lint-rust test-rust` pass (rustfmt, clippy `-D warnings`, tests).

## Modules

| Module | Spec | Go | Vectors |
|---|---|---|---|
| `proto` | README (Conventions) | internal/strictpb, wirepb | proto/ |
| `urls` | README (URLs) | internal/urls | urls.json |
| `identity` | identity.md | keys.go, domain.go, internal/domain | roster/network_id.json, roster/names.json |
| `noise` | handshake.md | internal/noise | noise/ |
| `pairing` | handshake.md (pairing code, invites) | pair_code.go | pairing/ |
| `roster` | roster.md | internal/roster, roster*.go | roster/ |
| `statement` | roster.md | statement.go, internal/roster/statement.go | statement/ |
| `guest` | guest.md | guest*.go, token*.go | guest/ |
| `mux` | mux.md | internal/mux | mux/ |
| `rtc`, `rtc_transport`, `rtc_portmap` | paths.md | rtc_*.go | none |
| `compress` | compression.md | internal/compress | compress/ |
| `discovery` | discovery.md | discovery/ | discovery/ |
| `state` | state.md | state/ | state/ |

Later layers (connections, paths, relay, forwarding, roster sync, nodekit,
the interop peer) build on these; see the interop contract in
`../interop/README.md`.
