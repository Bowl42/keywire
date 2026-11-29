import { expect, inject, test } from "vitest";
import { dial } from "./conn.ts";
import { isKeywireError } from "./errors.ts";
import { generateKeypair } from "./noise/crypto.ts";
import { pair } from "./pair.ts";
import { dialRelay } from "./relay.ts";
import { relayNetworkUrl } from "./relay-url.ts";

// A dial, a pairing and a relay session that the server answers by closing
// with 4002 fail as "incompatible-version", as a server of another keywire
// version answers a client of this one.
test("a server closing with 4002 fails the dial as incompatible-version", async () => {
  const url = inject("incompatibleURL");
  const network = new Uint8Array(32).fill(7);
  const keypair = await generateKeypair();
  const remote = (await generateKeypair()).publicKey;
  const opts = { app: "example.v0", network, keypair, remote };
  const failures = [
    await dial(url, opts).catch((e: unknown) => e),
    await pair(url, { ...opts, name: "Phone", secret: new Uint8Array(32) }).catch(
      (e: unknown) => e,
    ),
    await dialRelay(relayNetworkUrl(url, network), { network, keypair }).catch((e: unknown) => e),
  ];
  for (const failed of failures) {
    expect(failed).toBeInstanceOf(Error);
    expect(isKeywireError(failed, "incompatible-version")).toBe(true);
  }
});
