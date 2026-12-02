.PHONY: check gen wasm build generated test test-go test-ts test-rust test-rust-peer lint-rust test-examples fuzz lint lint-go lint-ts names optional

check: names generated lint optional test

# gen regenerates the Go and TypeScript code from proto/.
gen:
	buf generate

# wasm builds the zlib WebAssembly module keywire/compress inlines, with
# the Rust toolchain and zlib-rs version pinned, and fails unless its
# sha256 is the one committed (scripts/build-wasm.sh). The module is never
# committed: everything that compiles the TypeScript needs it first.
wasm:
	scripts/build-wasm.sh

# build builds the TypeScript packages' dist/.
build: wasm
	cd ts && pnpm build

GENERATED := go/internal/wirepb go/internal/statepb go/internal/discoverypb ts/packages/keywire/src/gen

# generated fails if the generated code differs from proto/ (make gen
# changed a tracked file against the index, or made one git does not
# track), or the WebAssembly module from its committed digest (make wasm).
# Regenerated code already staged passes, as in a clean checkout.
generated: gen wasm
	@git diff --quiet -- $(GENERATED) && test -z "$$(git ls-files --others --exclude-standard -- $(GENERATED))" || { git status --short -- $(GENERATED); echo "generated code is stale: run make gen and stage it"; exit 1; }

test: test-go test-ts test-rust test-examples

# go/state/sqlitestore is a module of its own (so the core requires no
# SQLite driver); it is tested and linted beside the core.
SQLITESTORE := go/state/sqlitestore

test-go:
	cd go && go test -race ./...
	cd $(SQLITESTORE) && go test -race ./...

# test-ts runs in Node, Chromium, WebKit and Firefox; the interop tests
# build and start the Go peer.
test-ts: wasm
	cd ts && pnpm test

# test-rust-peer runs the TypeScript and relay suites against the Rust peer.
test-rust-peer: wasm
	cd rust && cargo build --locked --release --bin keywire-peer
	cd ts && KEYWIRE_PEER="$(CURDIR)/rust/target/release/keywire-peer" pnpm test

# test-examples runs the chat examples: Go and TypeScript devices joining a
# Go host directly and through a relay; and a Worker built from the
# relay-cloudflare package outside the workspace.
test-examples: build
	scripts/test-examples.sh
	scripts/test-relay-package.sh

# fuzz runs every Go fuzz target for FUZZTIME (default 20s) each. make
# test runs only their seeds and the inputs kept in testdata/fuzz.
fuzz:
	scripts/fuzz.sh

lint: lint-go lint-ts lint-rust
	buf lint

lint-go:
	cd go && go vet ./... && golangci-lint run ./...
	cd $(SQLITESTORE) && go vet ./... && golangci-lint run ./...
	cd go && GOOS=windows GOARCH=amd64 go build ./... && GOOS=linux GOARCH=arm64 go build ./...

lint-ts: wasm
	cd ts && pnpm exec biome check . && pnpm typecheck

names:
	scripts/check-names.sh

# optional checks that the state package stays out of programs and bundles
# that do not import it.
optional: wasm
	scripts/check-optional.sh

# The Rust crate compiles proto/ itself (build.rs), so it has no generated
# code to check.
test-rust:
	cd rust && cargo test --locked --workspace --all-features

lint-rust:
	cd rust && cargo fmt --check && cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
