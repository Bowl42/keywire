import { hexToBytes as h } from "@noble/hashes/utils.js";
import { expect, test } from "vitest";
import vectors from "../../../../testdata/vectors/statement/statements.json";
import { checkPairCredentials, checkPairOptions } from "./conn.ts";

const network = h(vectors.network_id);
const phone = vectors.keys.find((k) => k.name === "phone-1")!;
const withKey = vectors.verify.find((c) => c.name === "member")!;
const withoutKey = vectors.verify.find((c) => c.name === "member-without-key")!;

// The dialer refuses an ack whose record lacks the key it stated, or
// carries another, and one carrying a key it did not state.
test("a pairing's credentials must carry the key the device stated", () => {
  const keyed = withKey.signer_proof.map(h);
  const noise = h(phone.noise);
  expect(() => checkPairCredentials(network, keyed, noise, h(phone.pub))).not.toThrow();
  expect(() => checkPairCredentials(network, keyed, noise, new Uint8Array(32).fill(9))).toThrow(
    /signing key/,
  );
  expect(() => checkPairCredentials(network, keyed, noise, undefined)).toThrow(/signing key/);
  // A member record without a key, from the roster of that case.
  const plain = withoutKey.roster.map(h).reverse();
  expect(() => checkPairCredentials(network, plain, noise, undefined)).not.toThrow();
  expect(() => checkPairCredentials(network, plain, noise, h(phone.pub))).toThrow(/signing key/);
});

test("a signer whose key is not a valid signing key is refused before pairing", () => {
  const opts = {
    app: "interop",
    network,
    keypair: { publicKey: new Uint8Array(32), privateKey: { dh: async () => new Uint8Array(32) } },
    remote: new Uint8Array(32),
    name: "Phone",
  };
  expect(() => checkPairOptions(opts)).not.toThrow();
  const bad = { publicKey: new Uint8Array(32), sign: async () => new Uint8Array(64) };
  expect(() => checkPairOptions({ ...opts, signer: bad })).toThrow(/valid signing key/);
});
