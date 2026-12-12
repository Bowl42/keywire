// The Go fixture binds both synthetic sites to plain loopback sockets.
// Keep the same manifest, role, expiry and signature checks as WSS.
import type { Bytes } from "@bowl42/keywire";
import { parseTerminalPins } from "../../keywire/dist/relay-server/transit-policy.js";

export * from "../../keywire/dist/relay-server/index.js";

export function terminalPins(binding: Bytes, manifest: Bytes) {
  return parseTerminalPins(binding, manifest, (origin) => {
    if (!/^ws:\/\/127\.0\.0\.1:\d+\/$/.test(origin)) throw new Error("expected loopback");
    return new URL(origin).host;
  });
}
