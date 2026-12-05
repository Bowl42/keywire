# Contributing

Thanks for helping. A few rules keep keywire what it is.

## Principles

- **Generic.** keywire is a transport library and knows nothing about the
  applications built on it. Changes add general mechanisms; policy that
  belongs to one application stays in that application. Applications pass
  their own identifiers (domain separators, labels); none are hard-coded.
- **Bounded.** Every buffer and queue has a limit fixed before anything is
  allocated, and input from a peer is checked strictly before it is used.
- **Configurable and strict.** Settings are caller parameters with
  defaults, each checked against a stated range.
- **Specified.** `spec/` is the protocol. A change to behaviour on the wire
  or to a public API changes the spec in the same pull request, and both
  implementations agree on it through the shared vectors in `testdata/`.
- **Optional costs nothing.** Optional modules (state, discovery) stay out
  of programs and bundles that do not import them
  (`scripts/check-optional.sh`).
- English throughout: code, comments, docs and commit messages.

## Working on it

You need Go (see `go/go.mod`), Node 24 with pnpm (`corepack enable`),
rustup, buf, golangci-lint and Playwright's browsers
(`cd ts/packages/keywire && pnpm exec playwright install`). rustup installs
the Rust toolchain `ts/packages/keywire/wasm/rust-toolchain.toml` pins, with
which `make wasm` builds the zlib WebAssembly module keywire/compress
inlines.

```sh
cd ts && pnpm install && cd ..
go -C interop/legacy mod download
make generated lint optional test
```

`make test` runs the Go tests with `-race`, the TypeScript tests in Node,
Chromium, WebKit and Firefox, the Go and TypeScript interop tests and the
examples. The published 0.6.1 Go peer is a setup dependency, downloaded
before testing; its test build disables module downloads. A fix comes with a test that fails without it.

`make gen` regenerates the Go and TypeScript code from `proto/`; commit the
result with the change.

The WebAssembly module is never committed: `make wasm` builds it, and every
target that compiles the TypeScript does so first. Its sha256 is committed
in `ts/packages/keywire/wasm/zlib-wasm.sha256`, and a build that gives other
bytes fails. A change to the module's sources, the toolchain or zlib-rs
records the new digest with `scripts/build-wasm.sh -update`.

Releases are made by `scripts/release.sh vX.Y.Z` from main: see the script
for what it commits, tags and packs.

## Pull requests

Keep a pull request to one change, describe what it changes and why, and
make sure the checks pass. Security problems are reported privately: see
[SECURITY.md](SECURITY.md).
