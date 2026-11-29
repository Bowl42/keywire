import type { Bytes } from "./backend.ts";

const PREFIX = Uint8Array.from([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
]);

export function encodePkcs8(raw: Bytes): Bytes {
  if (raw.length !== 32) throw new Error("noise: bad private key length");
  const pkcs8 = new Uint8Array(48);
  pkcs8.set(PREFIX);
  pkcs8.set(raw, PREFIX.length);
  return pkcs8;
}

export function decodePkcs8(pkcs8: Bytes): Bytes {
  if (pkcs8.length !== 48 || !PREFIX.every((b, i) => pkcs8[i] === b)) {
    throw new Error("noise: invalid X25519 PKCS #8");
  }
  return new Uint8Array(pkcs8.subarray(PREFIX.length));
}
