#!/bin/sh
# check-optional fails if an optional module reaches a program or bundle
# that does not import it: the state package (go/state, keywire/state),
# discovery (go/discovery, keywire/discovery) and the TypeScript stream
# codec (keywire/compress) must cost nothing to applications that use only
# the core.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Go: the chat example uses only the core and links no state code; the
# interop peer, which serves a State, does.
statesyms='keywire/go/state\.|keywire/go/internal/(stateshared|statepb|statewire)\.'
(cd go && go build -o "$tmp/chat" ./examples/chat && go build -o "$tmp/peer" ./cmd/keywire-peer)
go tool nm "$tmp/chat" >"$tmp/chat.nm"
go tool nm "$tmp/peer" >"$tmp/state.nm"
if grep -E -q "$statesyms" "$tmp/chat.nm"; then
	echo "check-optional: the core links the state package" >&2
	exit 1
fi
if ! grep -E -q "$statesyms" "$tmp/state.nm"; then
	echo "check-optional: the state symbols were not found where state is imported" >&2
	exit 1
fi

# Go: the chat example links no discovery code; the relay command, which
# imports it, does.
discsyms='keywire/go/discovery\.|keywire/go/internal/discoverypb\.'
(cd go && go build -o "$tmp/relay" ./cmd/keywire-relay)
go tool nm "$tmp/relay" >"$tmp/relay.nm"
if grep -E -q "$discsyms" "$tmp/chat.nm"; then
	echo "check-optional: the core links discovery" >&2
	exit 1
fi
if ! grep -E -q "$discsyms" "$tmp/relay.nm"; then
	echo "check-optional: the discovery symbols were not found where discovery is imported" >&2
	exit 1
fi

# Go: the SQLite store is a module of its own, so the core module requires
# no SQLite driver.
if (cd go && go list -m all) | grep -E -q 'sqlite'; then
	echo "check-optional: the core Go module requires a SQLite module" >&2
	exit 1
fi

# TypeScript: the main entry's bundle holds no state code; keywire/state's
# does.
esbuild=ts/node_modules/.bin/esbuild
src=ts/packages/keywire/src
"$esbuild" "$src/index.ts" --bundle --format=esm --platform=neutral --packages=external --log-level=error --outfile="$tmp/main.js"
"$esbuild" "$src/state/index.ts" --bundle --format=esm --platform=neutral --packages=external --log-level=error --outfile="$tmp/state.js"
if grep -E -q 'keywire state entry|StateFull' "$tmp/main.js"; then
	echo "check-optional: the main entry bundles the state module" >&2
	exit 1
fi
if ! grep -q 'keywire state entry' "$tmp/state.js"; then
	echo "check-optional: the state string was not found in keywire/state's bundle" >&2
	exit 1
fi
# TypeScript: the main entry's bundle holds no discovery code either;
# keywire/discovery's does.
"$esbuild" "$src/discovery/index.ts" --bundle --format=esm --platform=neutral --packages=external --log-level=error --outfile="$tmp/discovery.js"
if grep -q '23456789ABCDEFGHJKMNPQRSTVWXYZ' "$tmp/main.js"; then
	echo "check-optional: the main entry bundles discovery" >&2
	exit 1
fi
if ! grep -q '23456789ABCDEFGHJKMNPQRSTVWXYZ' "$tmp/discovery.js"; then
	echo "check-optional: the reach alphabet was not found in keywire/discovery's bundle" >&2
	exit 1
fi
# TypeScript: a relay that does not import keywire/relay-server/discovery
# bundles none of it, nor its listing messages; one that does, does.
"$esbuild" "$src/relay-server/index.ts" --bundle --format=esm --platform=neutral --packages=external --log-level=error --outfile="$tmp/relay.js"
"$esbuild" "$src/relay-server/discovery/index.ts" --bundle --format=esm --platform=neutral --packages=external --log-level=error --outfile="$tmp/relay-discovery.js"
if grep -E -q '23456789ABCDEFGHJKMNPQRSTVWXYZ|DiscoveryListing' "$tmp/relay.js"; then
	echo "check-optional: keywire/relay-server bundles discovery" >&2
	exit 1
fi
if ! grep -q '23456789ABCDEFGHJKMNPQRSTVWXYZ' "$tmp/relay-discovery.js" || ! grep -q 'DiscoveryListing' "$tmp/relay-discovery.js"; then
	echo "check-optional: discovery was not found in keywire/relay-server/discovery's bundle" >&2
	exit 1
fi
# TypeScript: the main entry's bundle holds no stream codec, decoder or
# encoder; keywire/compress's holds all three.
"$esbuild" "$src/compress/index.ts" --bundle --format=esm --platform=neutral --packages=external --log-level=error --outfile="$tmp/compress.js"
codec='keywire compress entry|code-length code|deflate output out of bounds'
if grep -E -q "$codec" "$tmp/main.js"; then
	echo "check-optional: the main entry bundles the stream codec" >&2
	exit 1
fi
for want in 'keywire compress entry' 'code-length code' 'deflate output out of bounds'; do
	if ! grep -q "$want" "$tmp/compress.js"; then
		echo "check-optional: '$want' was not found in keywire/compress's bundle" >&2
		exit 1
	fi
done
echo "check-optional: discovery stays out of the core in Go and TypeScript"
echo "check-optional: the stream codec stays out of the TypeScript core"
echo "check-optional: state stays out of the core in Go and TypeScript, and SQLite out of the core module"
