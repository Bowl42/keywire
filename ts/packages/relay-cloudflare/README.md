# keywire relay on Cloudflare Workers

The keywire relay, run as a Cloudflare Worker. Like `keywire-relay`, it
admits only members of a Network, guests with a share or an invite, and
devices pairing with one Node, and forwards their end-to-end encrypted
streams without being able to read them. It serves every application: the
relay handshake binds no application identifier.

Each Network gets a Durable Object of its own, named by the Network's id,
which holds that Network's sessions and its own Noise key. Besides relay
dials, the Worker answers only `GET /healthz`, and, serving discovery,
`/nearby` and `/reach`.

## Deploy

With a Cloudflare account and this repository checked out, and Node 24
with pnpm and rustup (the build makes the zlib WebAssembly module keywire
inlines):

```sh
(cd ts && pnpm install)
make build
cd ts/packages/relay-cloudflare
pnpm exec wrangler deploy
```

Or with the button, which forks the repository into your account and
deploys this directory:

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Bowl42/keywire/tree/main/ts/packages/relay-cloudflare)

Variables, in `wrangler.jsonc` or the dashboard:

- `NETWORKS`: if set, the only Networks served, as distinct lowercase hex
  ids separated by commas, without spaces.
- `DISCOVERY`: `on` serves discovery (`spec/discovery.md`): Nodes give it
  their listings, and web pages find them with `GET /nearby` and
  `POST /reach`. Off when empty. With it, `DISCOVERY_ORIGINS` are the
  origins of the application's pages whose scripts may read the answers,
  comma separated, and `DISCOVERY_SAME_NETWORK` the rule for nearby:
  `address` (the default), `address-or-ipv6-64` or `private`. The listings
  of every Network are held by one Durable Object, which answers the
  lookups; a relay without discovery never reaches it.

A variable the relay cannot take makes it answer every request, `/healthz`
included, with 500 and the reason, rather than serve something else.

`https://keywire-relay.<subdomain>.workers.dev/healthz` answers once the
relay is up. Give devices `wss://keywire-relay.<subdomain>.workers.dev/` as
a relay; they add their Network's id to the URL themselves.

## In your own Worker

The package, `@bowl42/keywire-relay-cloudflare` on npm, exports the Worker, its two
Durable Object classes and the `Env` they take. `@bowl42/keywire` is a peer
dependency: the Worker uses the application's own copy.

```sh
npm install @bowl42/keywire @bowl42/keywire-relay-cloudflare
```

A Worker of its own serves the relay by re-exporting them, and binds the
classes in its `wrangler.jsonc` as this directory's does:

```ts
import relay, { type Env } from "@bowl42/keywire-relay-cloudflare";

export { DiscoveryDirectoryObject, RelayNetwork } from "@bowl42/keywire-relay-cloudflare";

export default {
  fetch(req: Request, env: Env): Promise<Response> {
    return relay.fetch(req, env);
  },
} satisfies ExportedHandler<Env>;
```

Its declarations take the Workers runtime's types from the application,
as `wrangler types` writes them.

## Free plan

It runs on the Workers Free plan, whose daily limits on requests and Durable
Object time bound how many sessions it can carry each day; every relayed
message is Durable Object work.

## Test

`pnpm test` runs the Worker in local workerd against Go peers;
`pnpm perf` measures one relayed stream.

`DOMAIN` names the signature domain of the Networks served (spec/identity.md);
unset, it is `keywire`.

With `DISCOVERY=on`, `DISCOVERY_PAGE` optionally names the http(s) pairing
page (at most 128 bytes in the shared URL grammar). Listing results carry
it to publishers, and its origin is allowed automatically for lookups.

For a local two-site test, build the workspace, then run
`KEYWIRE_WORKERD=1 go test -race -count=1 -tags transitinterop -run '^TestTransitTypeScript$' .`
from the Go module. The test accepts only loopback WS origins in place of
public WSS origins. It verifies the Go-signed manifest in workerd.
Omit the environment variable for the Node terminal.
