import { describe, expect, test } from "vitest";
import { openSigner } from "./nodekit/sealed-signer.ts";
import { importKeypair } from "./noise/import.ts";
import { encodePkcs8 } from "./noise/pkcs8.ts";
import { parseStatement, seedSigner, signStatement } from "./roster/statement.ts";

// A Node Buffer's slice is a view of its memory: keywire must copy what it
// keeps of a caller's bytes, whatever kind of Uint8Array they are.
const NodeBuffer = (globalThis as { Buffer?: { from(b: Uint8Array): Uint8Array } }).Buffer;
const kinds: [string, (b: Uint8Array) => Uint8Array<ArrayBuffer>][] = [
  ["Uint8Array", (b) => new Uint8Array(b)],
];
if (NodeBuffer) kinds.push(["Buffer", (b) => NodeBuffer.from(b) as Uint8Array<ArrayBuffer>]);

const network = new Uint8Array(32).fill(3);

describe.each(kinds)("bytes kept from a caller's %s", (_kind, make) => {
  test("a seed signer keeps a seed of its own", async () => {
    const seed = make(new Uint8Array(32).fill(5));
    const signer = seedSigner(seed);
    const before = await signer.sign(Uint8Array.of(1));
    seed.fill(0);
    expect(await signer.sign(Uint8Array.of(1))).toEqual(before);
    expect(await seedSigner(new Uint8Array(32).fill(5)).sign(Uint8Array.of(1))).toEqual(before);
    const pub = signer.publicKey;
    pub.fill(0);
    expect(signer.publicKey).not.toEqual(pub);
  });

  test("a statement keeps data of its own, signed or parsed", async () => {
    const signer = seedSigner(new Uint8Array(32).fill(5));
    const data = make(Uint8Array.of(1, 2, 3));
    const st = await signStatement(signer, network, "doc", data);
    data.fill(9);
    expect(st.data).toEqual(Uint8Array.of(1, 2, 3));
    const { encodeStatement } = await import("./roster/statement.ts");
    const encoded = make(encodeStatement(st));
    const parsed = parseStatement(encoded);
    encoded.fill(0);
    expect(parsed.data).toEqual(Uint8Array.of(1, 2, 3));
    expect(parsed.signer).toEqual(signer.publicKey);
    expect(parsed.signature).toEqual(st.signature);
  });

  test("a raw sealed signer opens twice, and its record is left as it was", async () => {
    const seedBytes = new Uint8Array(32).fill(6);
    const publicKey = seedSigner(seedBytes).publicKey;
    const sealed = { kind: "raw-v1" as const, seed: make(seedBytes), publicKey: make(publicKey) };
    const first = await openSigner(sealed);
    const second = await openSigner(sealed);
    expect([...sealed.seed]).toEqual([...seedBytes]);
    const message = Uint8Array.of(7);
    expect(await first.sign(message)).toEqual(await seedSigner(seedBytes).sign(message));
    expect(await second.sign(message)).toEqual(await first.sign(message));
  });

  test("an imported keypair keeps its own private and public key", async () => {
    const raw = new Uint8Array(32).fill(8);
    const reference = await importKeypair(encodePkcs8(raw), await publicOf(raw));
    const pkcs8 = make(encodePkcs8(raw));
    const pub = make(await publicOf(raw));
    const kp = await importKeypair(pkcs8 as never, pub as never);
    pkcs8.fill(0);
    pub.fill(0);
    expect(kp.publicKey).toEqual(reference.publicKey);
    const peer = await publicOf(new Uint8Array(32).fill(9));
    expect(await kp.privateKey.dh(peer)).toEqual(await reference.privateKey.dh(peer));
  });
});

async function publicOf(raw: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const { x25519 } = await import("@noble/curves/ed25519.js");
  return new Uint8Array(x25519.getPublicKey(raw));
}
