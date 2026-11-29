import { ed25519 } from "@noble/curves/ed25519.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { concatBytes, hexToBytes as h } from "@noble/hashes/utils.js";
import { expect, test } from "vitest";
import vectors from "../../../../../testdata/vectors/roster/envelopes.json";
import { verify } from "./verify.ts";

const key = vectors.keys[0]!;
const network = h(vectors.network_id);
const payload = h(vectors.cases[0]!.envelope).subarray(97);
const message = concatBytes(
  new TextEncoder().encode("keywire roster v1\x00"),
  Uint8Array.of(1),
  network,
  payload,
);
const order = ed25519.Point.Fn.ORDER;
const torsion = ed25519.Point.fromBytes(
  h("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
);

function littleInt(b: Uint8Array): bigint {
  let n = 0n;
  for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]!);
  return n;
}

function scalarBytes(n: bigint): Uint8Array {
  const b = new Uint8Array(32);
  for (let i = 0; i < b.length; i++) {
    b[i] = Number(n & 255n);
    n >>= 8n;
  }
  return b;
}

function signature(
  signer: Uint8Array,
  nonce: bigint,
  torsionPart: bigint,
): { sig: Uint8Array; k: bigint } {
  const r = ed25519.Point.BASE.multiplyUnsafe(nonce)
    .add(torsion.multiplyUnsafe(torsionPart))
    .toBytes();
  const k = littleInt(sha512(concatBytes(r, signer, message))) % order;
  const secret = ed25519.utils.getExtendedPublicKey(h(key.seed)).scalar;
  return { sig: concatBytes(r, scalarBytes((nonce + k * secret) % order)), k };
}

test("rejects a cofactored-only signature accepted by Noble strict mode", () => {
  const signer = h(key.pub);
  const { sig } = signature(signer, 1n, 1n);
  expect(ed25519.verify(sig, message, signer, { zip215: false })).toBe(true);
  expect(verify(signer, sig, network, payload)).toBe(false);
});

test("accepts a mixed-order signer when the full equation holds", () => {
  const signer = ed25519.Point.fromBytes(h(key.pub)).add(torsion).toBytes();
  // R's torsion must cancel [k]A's torsion in the full equation.
  for (let nonce = 1n; nonce <= 256n; nonce++) {
    const { sig, k } = signature(signer, nonce, 1n);
    if ((k + 1n) % 8n !== 0n) continue;
    expect(ed25519.verify(sig, message, signer, { zip215: false })).toBe(true);
    expect(verify(signer, sig, network, payload)).toBe(true);
    return;
  }
  throw new Error("synthetic mixed-order signature search exhausted");
});
