import { type RelaySettings, settings } from "./config.ts";
import { DIRECTORY } from "./directory-object.ts";
import type { Env } from "./env.ts";
import { urlNetwork } from "./request.ts";
import { terminal } from "./terminal.ts";

export { DiscoveryDirectoryObject } from "./directory-object.ts";
export type { Env } from "./env.ts";
export { RelayNetwork } from "./relay-network.ts";

// The Worker answers health checks itself, naming no Network or Node, hands
// each dial to the object of the Network its URL names and, serving
// discovery, its lookups to the one directory.
export default {
  async fetch(req, env): Promise<Response> {
    let config: RelaySettings;
    try {
      config = settings(env);
    } catch (error) {
      // A relay misconfigured serves nothing rather than something else.
      return new Response(`relay misconfigured: ${(error as Error).message}\n`, { status: 500 });
    }
    const url = new URL(req.url);
    if (url.pathname === "/.well-known/keywire-transit" && req.method === "GET") {
      const withdrawal = env.TRANSIT_WITHDRAW;
      if (
        withdrawal &&
        /^[0-9a-f]{64}$/.test(withdrawal) &&
        (!config.networks.length || config.networks.includes(withdrawal))
      )
        return env.RELAY_NETWORK.getByName(withdrawal).fetch(req);
      const pins = terminal(env);
      if (!pins || pins.host !== url.host) return new Response(null, { status: 404 });
      return env.RELAY_NETWORK.getByName(pins.scope).fetch(req);
    }
    if (url.pathname === "/healthz" && req.method === "GET")
      return Response.json({ ok: true }, { headers: { "Cache-Control": "no-store" } });
    if (config.discovery && (url.pathname === "/nearby" || url.pathname === "/reach"))
      return env.DISCOVERY_DIRECTORY.getByName(DIRECTORY).fetch(req);
    const network = urlNetwork(url.pathname);
    if (network === "") return new Response("no network\n", { status: 400 });
    if (config.networks.length && !config.networks.includes(network))
      return new Response("network not served\n", { status: 403 });
    if (req.headers.get("Upgrade")?.toLowerCase() !== "websocket")
      return new Response("upgrade required\n", { status: 426 });
    return env.RELAY_NETWORK.getByName(network).fetch(req);
  },
} satisfies ExportedHandler<Env>;
