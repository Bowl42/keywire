#!/usr/bin/env bash
# release.sh releases keywire VERSION (vX.Y.Z) from main.
#
#   scripts/release.sh VERSION
#
# On main, after make check passes, it commits the release: the TypeScript
# packages at version X.Y.Z, and the SQLite store requiring the core at
# VERSION (its replace of the core by ../.. stays: Go ignores it in a
# dependency, and it keeps the two in step here). It tags that commit as Go
# wants the modules tagged, go/VERSION and go/state/sqlitestore/VERSION, and
# VERSION for the release as a whole.
#
# Then, from a clean worktree of the tag, it builds the zlib WebAssembly
# module (checked against its committed digest) and the TypeScript
# packages, and packs @bowl42/keywire and @bowl42/keywire-relay-cloudflare into
# release/VERSION/. Nothing built is committed.
#
# It pushes and publishes nothing; it prints the commands that do.
set -euo pipefail

version=${1:-}
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "usage: scripts/release.sh vX.Y.Z" >&2; exit 2; }
cd "$(dirname "$0")/.."
root=$(pwd)
[ "$(git branch --show-current)" = main ] || { echo "release: not on main" >&2; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "release: the tree has changes" >&2; exit 1; }
for tag in "$version" "go/$version" "go/state/sqlitestore/$version"; do
  ! git rev-parse -q --verify "refs/tags/$tag" >/dev/null || { echo "release: $tag exists" >&2; exit 1; }
done
out=$root/release/$version
[ ! -e "$out" ] || { echo "release: $out exists" >&2; exit 1; }

make check

node - "${version#v}" ts/packages/keywire/package.json ts/packages/relay-cloudflare/package.json <<'JS'
const { readFileSync, writeFileSync } = require("node:fs");
const [version, ...files] = process.argv.slice(2);
for (const file of files) {
  const pkg = JSON.parse(readFileSync(file, "utf8"));
  pkg.version = version;
  writeFileSync(file, `${JSON.stringify(pkg, null, 2)}\n`);
}
JS
(cd go/state/sqlitestore && go mod edit -require="github.com/Bowl42/keywire/go@$version")
git add ts/packages/keywire/package.json ts/packages/relay-cloudflare/package.json go/state/sqlitestore/go.mod
git commit -q -m "chore(release): $version

The TypeScript packages at ${version#v}, and the SQLite store on the core at $version.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
for tag in "$version" "go/$version" "go/state/sqlitestore/$version"; do
  git tag -a "$tag" -m "keywire $version"
done

work=$(mktemp -d)
trap 'git worktree remove --force "$work" 2>/dev/null || true; rm -rf "$work"' EXIT
git worktree add -q --detach "$work" "$version"
mkdir -p "$out"
(
  cd "$work"
  scripts/build-wasm.sh
  cd ts
  pnpm install --frozen-lockfile >/dev/null
  pnpm -r build >/dev/null
  for pkg in keywire relay-cloudflare; do
    (cd "packages/$pkg" && pnpm pack --pack-destination "$out" >/dev/null)
  done
)
for tgz in "$out"/*.tgz; do
  if tar -xOf "$tgz" package/package.json | grep -q '"workspace:'; then
    echo "release: $tgz still names a workspace: dependency" >&2
    exit 1
  fi
  # The packages are published as @bowl42/keywire and
  # @bowl42/keywire-relay-cloudflare; the bare name is not ours on npm.
  if tar -xOf "$tgz" package/package.json | grep -q '"keywire"'; then
    echo "release: $tgz names the bare package keywire" >&2
    exit 1
  fi
done

v=${version#v}
echo "released $version at $(git rev-parse --short "$version^{commit}"), packed in $out; to publish:"
echo "  git push origin main $version go/$version go/state/sqlitestore/$version"
echo "  npm publish --access public $out/bowl42-keywire-$v.tgz"
echo "  npm publish --access public $out/bowl42-keywire-relay-cloudflare-$v.tgz"
