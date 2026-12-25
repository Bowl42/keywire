#!/usr/bin/env bash
# release.sh releases keywire VERSION (vX.Y.Z) from main.
#
#   scripts/release.sh VERSION
#
# On main, after make check passes, it commits the release: the TypeScript
# packages at version X.Y.Z, and the SQLite and OpenTelemetry adapters
# requiring the core at VERSION (their local replaces stay: Go ignores
# them in dependencies). It tags the commit as Go wants the modules tagged:
# go/VERSION, go/state/sqlitestore/VERSION and go/otel/VERSION, and
# VERSION for the release as a whole.
#
# Then, from a clean worktree of the tag, scripts/pack.sh builds the zlib
# WebAssembly module (checked against its committed digest) and the
# TypeScript packages, and packs @openvandra/keywire and
# @openvandra/keywire-relay-cloudflare into release/VERSION/. Nothing built is
# committed.
#
# It pushes and publishes nothing; it prints the commands that do. Pushing
# the VERSION tag, on its own after the others, runs the release workflow,
# which packs the tag the same way and publishes both packages with
# provenance.
set -euo pipefail

version=${1:-}
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "usage: scripts/release.sh vX.Y.Z" >&2; exit 2; }
cd "$(dirname "$0")/.."
root=$(pwd)
[ "$(git branch --show-current)" = main ] || { echo "release: not on main" >&2; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "release: the tree has changes" >&2; exit 1; }
for tag in "$version" "go/$version" "go/state/sqlitestore/$version" "go/otel/$version"; do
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
(cd go/state/sqlitestore && go mod edit -require="github.com/openvandra/keywire/go@$version")
(cd go/otel && go mod edit -require="github.com/openvandra/keywire/go@$version")
git add ts/packages/keywire/package.json ts/packages/relay-cloudflare/package.json go/state/sqlitestore/go.mod go/otel/go.mod
git commit -q -m "chore(release): $version

The TypeScript packages at ${version#v}, and the SQLite and OpenTelemetry adapters on the core at $version.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
for tag in "$version" "go/$version" "go/state/sqlitestore/$version" "go/otel/$version"; do
  git tag -a "$tag" -m "keywire $version"
done

work=$(mktemp -d)
trap 'git worktree remove --force "$work" 2>/dev/null || true; rm -rf "$work"' EXIT
git worktree add -q --detach "$work" "$version"
"$work/scripts/pack.sh" "$out"

v=${version#v}
echo "released $version at $(git rev-parse --short "$version^{commit}"), packed in $out; to publish:"
echo "  git push origin main go/$version go/state/sqlitestore/$version go/otel/$version"
echo "  git push origin $version"
echo "the $version tag, pushed on its own (GitHub fires no push event for more than three tags at once),"
echo "runs the release workflow, which publishes both packages to npm; if it did not run:"
echo "  gh workflow run release.yml -f tag=$version"
echo "or by hand:"
echo "  npm publish --access public $out/openvandra-keywire-$v.tgz"
echo "  npm publish --access public $out/openvandra-keywire-relay-cloudflare-$v.tgz"
