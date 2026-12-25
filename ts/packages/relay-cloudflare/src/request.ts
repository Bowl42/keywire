import { relayUrlNetwork } from "@openvandra/keywire/relay-server";

// urlNetwork is the Network a dial names as the last element of its URL path,
// in lowercase hex, or "" for none.
export const urlNetwork = relayUrlNetwork;

// clientAddress is the address Cloudflare gives for the client, which it
// sets itself on every request a Worker takes; "" for none.
export function clientAddress(headers: Headers): string {
  return headers.get("CF-Connecting-IP") ?? "";
}
