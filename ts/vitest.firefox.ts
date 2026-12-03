import { mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// On macOS 27, Playwright's Firefox (157 and 159) exits with "Could not find
// profile folder": it still resolves ~/Library/Application Support/Firefox,
// which the OS now withholds. Pointing CoreFoundation at a scratch home lets it
// start. Drop this once a Playwright Firefox build launches without it.
//
// The WebRTC interop tests connect to a peer on the same host: Firefox must
// offer loopback candidates under their real addresses, not mDNS names.
export function firefoxLaunchOptions(): {
  env?: Record<string, string | undefined>;
  firefoxUserPrefs: Record<string, boolean>;
} {
  const firefoxUserPrefs = {
    "media.peerconnection.ice.loopback": true,
    "media.peerconnection.ice.obfuscate_host_addresses": false,
  };
  if (process.platform !== "darwin") return { firefoxUserPrefs };
  const home = join(tmpdir(), "keywire-firefox-home");
  mkdirSync(home, { recursive: true });
  return { env: { ...process.env, CFFIXED_USER_HOME: home }, firefoxUserPrefs };
}
