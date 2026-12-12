import { terminalPins } from "@bowl42/keywire/relay-server";
import { settings } from "./config.ts";
import type { Env } from "./env.ts";

// Unsupported or expired settings disable only the optional role.
export function terminal(env: Env) {
  if (env.TRANSIT_WITHDRAW) return;
  const { TRANSIT_BINDING: b, TRANSIT_MANIFEST: m } = env;
  if (!b || !m || b.length > 5900 || m.length > 144) return;
  try {
    const decode = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
    const p = terminalPins(decode(b), decode(m));
    const networks = settings(env).networks;
    if (networks.length && !networks.includes(p.scope)) return;
    return p;
  } catch {
    return;
  }
}
