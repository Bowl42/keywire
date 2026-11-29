#!/usr/bin/env bash
# Runs every Go fuzz target for FUZZTIME each (default 20s). A failure
# leaves its input in the package's testdata/fuzz, where go test then runs
# it as a regular test until it is fixed; commit it with the fix.
set -euo pipefail

cd "$(dirname "$0")/../go"
fuzztime=${FUZZTIME:-20s}
for pkg in $(go list ./...); do
	for target in $(go test -list '^Fuzz' "$pkg" | grep '^Fuzz' || true); do
		echo "== $pkg $target"
		go test -run '^$' -fuzz "^$target\$" -fuzztime "$fuzztime" "$pkg"
	done
done
