import { toBinary } from "@bufbuild/protobuf";
import { ed25519 } from "@noble/curves/ed25519.js";
import { type GuestHello, TokenKind, TokenSchema } from "../gen/keywire/v1/guest_pb.ts";
import { concat } from "../noise/crypto.ts";
import { verifyToken } from "../token.ts";
import { equalBytes } from "./equal-bytes.ts";
import { freshRoster } from "./roster.ts";

export function checkGuestHello(
  hello: GuestHello,
  network: Uint8Array,
  remote: Uint8Array,
  node: Uint8Array,
  nowMs: number,
  domain?: string,
): void {
  const anonymous = hello.network.length === 0;
  if (network.length !== 32 || node.length !== 32 || remote.length !== 32)
    throw new Error("keywire: invalid guest identity");
  if (anonymous) {
    if (hello.records.length) throw new Error("keywire: anonymous guest has records");
  } else {
    if (hello.network.length !== 32 || equalBytes(hello.network, network))
      throw new Error("keywire: invalid guest network");
    const roster = freshRoster(hello.network, hello.records, nowMs, domain);
    const member = roster.members(nowMs).find((m) => equalBytes(m.noiseKey, remote));
    if (
      roster.admitted(remote, nowMs)?.role !== "member" ||
      !member ||
      member.expiresMs <= Math.max(0, nowMs)
    )
      throw new Error("keywire: guest must be an unexpired member");
  }
  if (hello.share) {
    const token = verifyToken(toBinary(TokenSchema, hello.share), network, nowMs, domain);
    if (
      token.kind !== TokenKind.SHARE ||
      !equalBytes(token.nodeKey, node) ||
      token.anonymous !== anonymous ||
      !equalBytes(token.grantee, anonymous ? remote : hello.network)
    )
      throw new Error("keywire: invalid guest share");
  }
}

export function inviteMessage(
  domain: string,
  binding: Uint8Array,
  network: Uint8Array,
): Uint8Array<ArrayBuffer> {
  return concat(new TextEncoder().encode(`${domain}\x00`), binding.slice(), network.slice());
}

export function checkInviteKey(seed: Uint8Array, publicKey: Uint8Array): void {
  if (seed.length !== 32 || !equalBytes(ed25519.getPublicKey(seed), publicKey))
    throw new Error("keywire: invalid invite key");
}
