import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { equalBytes } from "../guest/equal-bytes.ts";
import type { Bytes } from "../noise/crypto.ts";
import { requireTransit } from "./transit-link.ts";

export const TRANSIT = "keywire.transit.v1";
const prefix = new TextEncoder().encode(`${TRANSIT}\0`);

// Deployment values are public. Neither the seed nor a signing oracle
// lives in the Worker. The DO separately checks its live Network key.
export function terminalPins(binding: Bytes, manifest: Bytes) {
  return parseTerminalPins(binding, manifest, (origin) => {
    requireTransit(/^wss:\/\/[^/?#@\\\s]+\/?$/.test(origin));
    return new URL(origin).host;
  });
}

// Only the loopback interop fixture supplies a different origin grammar.
// The public relay-server entry exports terminalPins alone.
export function parseTerminalPins(
  binding: Bytes,
  manifest: Bytes,
  hostOf: (origin: string) => string,
) {
  requireTransit(binding.length < 4400 && equalBytes(binding.slice(0, prefix.length), prefix));
  let pos = prefix.length;
  const network = binding.slice(pos, pos + 32);
  requireTransit(network.some(Boolean));
  pos += 32;
  function site() {
    const end = binding.indexOf(0, pos);
    requireTransit(end > pos && end - pos <= 2048 && binding.length >= end + 73);
    const origin = new TextDecoder("utf-8", { fatal: true }).decode(binding.slice(pos, end));
    const host = hostOf(origin);
    pos = end + 73;
    const key = binding.slice(end + 1, end + 33);
    const sign = binding.slice(end + 33, end + 65);
    requireTransit(
      key.some(Boolean) && sign.some(Boolean) && binding.slice(end + 65, pos).some(Boolean),
    );
    return {
      key,
      sign,
      host,
      generation: new DataView(binding.buffer, binding.byteOffset + pos - 8).getBigUint64(0),
    };
  }
  const first = site();
  const last = site();
  const id = sha256(binding);
  requireTransit(
    pos === binding.length &&
      first.host !== last.host &&
      !equalBytes(first.key, last.key) &&
      !equalBytes(first.sign, last.sign) &&
      manifest.length === 106 &&
      equalBytes(id, manifest.slice(0, 32)) &&
      manifest[32] === 2 &&
      manifest[33] === 138,
  );
  const expires =
    Number(new DataView(manifest.buffer, manifest.byteOffset).getBigUint64(34)) * 1000;
  requireTransit(
    expires > Date.now() &&
      expires - Date.now() <= 86400000 &&
      ed25519.verify(manifest.slice(42), manifest.slice(0, 42), last.sign, { zip215: false }),
  );
  return {
    id,
    network,
    scope: bytesToHex(network),
    first: first.key,
    key: last.key,
    host: last.host,
    generation: last.generation,
    binding,
    expires,
    manifest,
  };
}
export type TerminalPins = ReturnType<typeof terminalPins>;
