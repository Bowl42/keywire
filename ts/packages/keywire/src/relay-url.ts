import type { Bytes } from "./noise/crypto.ts";

// relayNetworkUrl is the URL at which a device of network dials the Relay at
// base. Naming the Network in it lets a Relay pick where its sessions meet
// before any message, as one that keeps each Network in its own instance
// must.
export function relayNetworkUrl(base: string, network: Bytes): string {
  const url = new URL(base);
  const id = Array.from(network, (b) => b.toString(16).padStart(2, "0")).join("");
  url.pathname = `${url.pathname.replace(/\/+$/, "")}/${id}`;
  return url.toString();
}
