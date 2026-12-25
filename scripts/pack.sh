#!/usr/bin/env bash
# pack.sh packs the TypeScript packages of this tree for npm.
#
#   scripts/pack.sh OUT
#
# It builds the zlib WebAssembly module (checked against its committed
# digest) and the TypeScript packages, and packs @openvandra/keywire and
# @openvandra/keywire-relay-cloudflare into OUT. It fails if a package still
# names a workspace: dependency or the bare name keywire. scripts/release.sh
# runs it in a worktree of the release tag, the release workflow in a
# checkout of it.
set -euo pipefail

[ $# -eq 1 ] || { echo "usage: scripts/pack.sh OUT" >&2; exit 2; }
mkdir -p "$1"
out=$(cd "$1" && pwd)
cd "$(dirname "$0")/.."

scripts/build-wasm.sh
(
  cd ts
  pnpm install --frozen-lockfile >/dev/null
  pnpm -r build >/dev/null
  for pkg in keywire relay-cloudflare; do
    (cd "packages/$pkg" && pnpm pack --pack-destination "$out" >/dev/null)
  done
)
for tgz in "$out"/*.tgz; do
  if tar -xOf "$tgz" package/package.json | grep -q '"workspace:'; then
    echo "pack: $tgz still names a workspace: dependency" >&2
    exit 1
  fi
  # The packages are published as @openvandra/keywire and
  # @openvandra/keywire-relay-cloudflare; the bare name is not ours on npm.
  if tar -xOf "$tgz" package/package.json | grep -q '"keywire"'; then
    echo "pack: $tgz names the bare package keywire" >&2
    exit 1
  fi
done
