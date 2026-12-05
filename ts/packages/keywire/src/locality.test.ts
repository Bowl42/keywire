import { hexToBytes } from "@noble/hashes/utils.js";
import { expect, it, vi } from "vitest";
import vector from "../../../../testdata/vectors/locality.json";
import { DEFAULT_DOMAIN } from "./domain.ts";
import { dialGuest } from "./guest.ts";
import { verifyLocalityProof } from "./locality.ts";
import { generateKeypair } from "./noise/crypto.ts";

vi.mock("./guest.ts", { spy: true });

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
  expect(verifyLocalityProof(options)).toMatchObject({
    url: "ws://10.23.0.9:7878/ws",
    expiresMs: vector.now + 30_000,
  });
  for (const prefix of [
    { address: Uint8Array.of(10, 23, 0, 8), bits: 31 },
    { address: Uint8Array.of(10, 23, 0, 9), bits: 32 },
  ])
    expect(verifyLocalityProof({ ...options, prefixes: [prefix] }).url).toBe(
      "ws://10.23.0.9:7878/ws",
    );
  for (const change of [
    { nonce: new Uint8Array(32) },
    { hostKey: new Uint8Array(32) },
    { network: new Uint8Array(32) },
    { observedIPv4: Uint8Array.of(10, 23, 0, 10) },
    { observedIPv4: Uint8Array.of(127, 0, 0, 1) },
    { prefixes: [] },
    { prefixes: [{ address: Uint8Array.of(10, 23, 0, 8), bits: 32 }] },
    { response: new Uint8Array(0) },
  ])
    expect(() => verifyLocalityProof({ ...options, ...change })).toThrow();
});

it("refuses expired native permission and a destination no longer on-link before dialing", async () => {
  const proof = verifyLocalityProof({
    network: hexToBytes(vector.network),
    hostKey: hexToBytes(vector.host),
    nonce: hexToBytes(vector.nonce),
    response: hexToBytes(vector.response),
    observedIPv4: Uint8Array.of(10, 23, 0, 9),
    prefixes: [{ address: Uint8Array.of(10, 23, 0, 0), bits: 24 }],
    nowMs: vector.now,
  });
  const options = {
    app: "synthetic",
    keypair: await generateKeypair(),
  };
  try {
    vi.spyOn(Date, "now").mockReturnValue(vector.now + 30_001);
    await expect(
      proof.dialAnonymous(options, () => [{ address: Uint8Array.of(10, 23, 0, 0), bits: 24 }]),
    ).rejects.toThrow("expired");
    vi.spyOn(Date, "now").mockReturnValue(vector.now);
    await expect(proof.dialAnonymous(options, () => [])).rejects.toThrow("no longer on-link");
  } finally {
    vi.restoreAllMocks();
  }
});

it("dials only the fixed URL and pinned identity after successful native verification", async () => {
  const proof = verifyLocalityProof({
    network: hexToBytes(vector.network),
    hostKey: hexToBytes(vector.host),
    nonce: hexToBytes(vector.nonce),
    response: hexToBytes(vector.response),
    observedIPv4: Uint8Array.of(10, 23, 0, 9),
    prefixes: [{ address: Uint8Array.of(10, 23, 0, 0), bits: 24 }],
    nowMs: vector.now,
  });
  const connection = {} as Awaited<ReturnType<typeof dialGuest>>;
  const options = {
    app: "synthetic",
    keypair: await generateKeypair(),
    network: new Uint8Array(32),
    remote: new Uint8Array(32),
    domain: "other",
    anonymous: false,
  };
  try {
    vi.spyOn(Date, "now").mockReturnValue(vector.now);
    vi.mocked(dialGuest).mockResolvedValueOnce(connection);
    expect(
      await proof.dialAnonymous(options, () => [
        { address: Uint8Array.of(10, 23, 0, 0), bits: 24 },
      ]),
    ).toBe(connection);
    expect(dialGuest).toHaveBeenCalledWith(
      "ws://10.23.0.9:7878/ws",
      expect.objectContaining({
        network: hexToBytes(vector.network),
        remote: hexToBytes(vector.host),
        domain: DEFAULT_DOMAIN,
        anonymous: true,
      }),
    );
  } finally {
    vi.restoreAllMocks();
  }
});
