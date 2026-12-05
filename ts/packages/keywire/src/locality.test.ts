import { hexToBytes } from "@noble/hashes/utils.js";
import { expect, it } from "vitest";
import vector from "../../../../testdata/vectors/locality.json";
import { verifyLocalityProof } from "./locality.ts";

it("verifies a native proof and refuses another nonce, host or observed source", () => {
  const options = {
    network: hexToBytes(vector.network),
    hostKey: hexToBytes(vector.host),
    nonce: hexToBytes(vector.nonce),
    response: hexToBytes(vector.response),
    observedIPv4: Uint8Array.of(10, 23, 0, 9),
    prefixes: [{ address: Uint8Array.of(10, 23, 0, 0), bits: 24 }],
    nowMs: vector.now,
  };
  expect(verifyLocalityProof(options)).toEqual({
    url: "ws://10.23.0.9:7878/ws",
    expiresMs: vector.now + 30_000,
  });
  for (const change of [
    { nonce: new Uint8Array(32) },
    { hostKey: new Uint8Array(32) },
    { network: new Uint8Array(32) },
    { observedIPv4: Uint8Array.of(10, 23, 0, 10) },
    { observedIPv4: Uint8Array.of(127, 0, 0, 1) },
    { prefixes: [] },
    { response: new Uint8Array(0) },
  ])
    expect(() => verifyLocalityProof({ ...options, ...change })).toThrow();
});
