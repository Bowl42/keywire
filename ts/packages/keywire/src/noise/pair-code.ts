import { type Bytes, hash } from "./crypto.ts";

// pairingCode is the six-digit code both sides of a pairing show, derived
// from the handshake hash exactly as the Node derives it: a person comparing
// them catches a third device that paired with a leaked invite.
export async function pairingCode(handshakeHash: Bytes): Promise<string> {
  const digest = await hash(
    new TextEncoder().encode("keywire pairing code v1"),
    Uint8Array.of(0),
    handshakeHash,
  );
  return (new DataView(digest.buffer, digest.byteOffset, 4).getUint32(0) % 1_000_000)
    .toString()
    .padStart(6, "0");
}
