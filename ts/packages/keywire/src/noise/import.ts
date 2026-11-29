import { getBackend } from "./backends.ts";
import { type Bytes, dh, type Keypair } from "./crypto.ts";

// WebCrypto imports keep the private key non-extractable.
export async function importKeypair(pkcs8: Bytes, publicKey: Bytes): Promise<Keypair> {
  if (publicKey.length !== 32) throw new Error("noise: bad public key length");
  const backend = getBackend();
  const privateKey = await backend.importPkcs8(pkcs8);
  const peer = await backend.generateKeypair();
  const actual = await dh(privateKey, peer.publicKey);
  const expected = await dh(peer.privateKey, publicKey);
  if (!actual.every((b, i) => b === expected[i])) throw new Error("noise: keypair mismatch");
  return { privateKey, publicKey: new Uint8Array(publicKey) };
}
