#!/usr/bin/env bash
# Builds a Worker outside the workspace from the relay-cloudflare package,
# as an application would: it links @openvandra/keywire and @openvandra/keywire-relay-cloudflare,
# re-exports the Worker and its Durable Objects, checks its types against
# the Workers runtime's own and bundles it. Needs the TypeScript packages
# built: make build.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
pkg="$root/ts/packages"
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT

mkdir -p "$dir/src" "$dir/node_modules/@openvandra"
ln -s "$pkg/keywire" "$dir/node_modules/@openvandra/keywire"
ln -s "$pkg/relay-cloudflare" "$dir/node_modules/@openvandra/keywire-relay-cloudflare"

cat >"$dir/src/index.ts" <<'TS'
import relay, { type Env } from "@openvandra/keywire-relay-cloudflare";

export { DiscoveryDirectoryObject, RelayNetwork } from "@openvandra/keywire-relay-cloudflare";

export default {
  fetch(req: Request, env: Env): Promise<Response> {
    return relay.fetch(req, env);
  },
} satisfies ExportedHandler<Env>;
TS
cat >"$dir/wrangler.jsonc" <<'JSON'
{
  "name": "relay-package-test",
  "main": "src/index.ts",
  "compatibility_date": "2026-11-01",
  "durable_objects": {
    "bindings": [
      { "name": "RELAY_NETWORK", "class_name": "RelayNetwork" },
      { "name": "DISCOVERY_DIRECTORY", "class_name": "DiscoveryDirectoryObject" }
    ]
  },
  "migrations": [{ "tag": "v1", "new_sqlite_classes": ["RelayNetwork", "DiscoveryDirectoryObject"] }]
}
JSON
cat >"$dir/tsconfig.json" <<'JSON'
{
  "compilerOptions": {
    "target": "ES2024",
    "lib": ["ES2024"],
    "module": "ESNext",
    "moduleResolution": "Bundler",
    "strict": true,
    "noEmit": true,
    "types": ["./worker-configuration.d.ts"]
  },
  "include": ["src"]
}
JSON

wrangler="$pkg/relay-cloudflare/node_modules/.bin/wrangler"
cd "$dir"
"$wrangler" types >types.out 2>&1 || { cat types.out >&2; exit 1; }
"$root/ts/node_modules/.bin/tsc" -p .
"$wrangler" deploy --dry-run --outdir out >deploy.out 2>&1 || { cat deploy.out >&2; exit 1; }
# The bundle exports the Worker and both Durable Object classes.
exports=$(sed -n '/^export {/,/};/p' out/index.js | tr -d ' \n')
[ "$exports" = "export{DiscoveryDirectoryObject,RelayNetwork,index_defaultasdefault};" ] ||
	{ echo "relay package: the bundle exports $exports" >&2; exit 1; }
echo "relay package: OK"
