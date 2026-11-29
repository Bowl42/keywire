import { resolveDomain } from "./domain.ts";
import { TokenKind, TokenSchema } from "./gen/keywire/v1/guest_pb.ts";
import { equalBytes } from "./guest/equal-bytes.ts";
import { freshRoster } from "./guest/roster.ts";
import { invalidToken, tokenPayload } from "./guest/token-payload.ts";
import { concat } from "./noise/crypto.ts";
import { maxCredentials, maxEnvelopeSize, memberGrace } from "./roster/limits.ts";
import { verifyBytes } from "./roster/verify.ts";
import { decode } from "./strict-proto.ts";

export { TokenKind };

// MAX_INVITE_LIFETIME_MS bounds how long an invite lasts from when it is
// signed.
export const MAX_INVITE_LIFETIME_MS = 24 * 60 * 60 * 1000;

export interface Token {
  kind: TokenKind;
  network: Uint8Array;
  nodeId: Uint8Array;
  nodeKey: Uint8Array;
  // Zero means no expiry; bigint preserves the wire's full int64 range.
  expiresMs: bigint;
  inviteKey: Uint8Array;
  shareId: Uint8Array;
  grantee: Uint8Array;
  grant: Uint8Array;
  anonymous: boolean;
}

const maxEnvelope = 8192;
export const maxToken = maxEnvelope + maxCredentials * (maxEnvelopeSize + 8) + 8;

export function tokenWire(encoded: Uint8Array) {
  if (encoded.length > maxToken) invalidToken();
  const wire = decode(TokenSchema, encoded.slice());
  if (wire.envelope.length < 98 || wire.envelope.length > maxEnvelope || wire.envelope[0] !== 1)
    invalidToken();
  return wire;
}

export function verifyToken(
  encoded: Uint8Array,
  network: Uint8Array,
  nowMs: number,
  domain?: string,
): Token {
  if (network.length !== 32 || !Number.isFinite(nowMs)) invalidToken();
  const wire = tokenWire(encoded);
  const env = wire.envelope;
  const payload = env.subarray(97);
  const signer = env.subarray(1, 33);
  const message = concat(
    new TextEncoder().encode(`${resolveDomain(domain)} token v1\x00`),
    Uint8Array.of(1),
    network.slice(),
    payload.slice(),
  );
  if (!verifyBytes(signer, env.subarray(33, 97), message)) invalidToken();
  const p = tokenPayload(payload);
  if (p.expiresMs !== 0n && p.expiresMs <= BigInt(Math.trunc(nowMs))) invalidToken();
  // An invite lives at most MAX_INVITE_LIFETIME_MS, give or take the clocks.
  if (
    p.kind === TokenKind.INVITE &&
    p.expiresMs > BigInt(Math.trunc(nowMs) + MAX_INVITE_LIFETIME_MS + memberGrace)
  )
    invalidToken();
  const roster = freshRoster(network, wire.chain, nowMs, domain);
  const owner = roster
    .owners()
    .find((o) => !o.conflict && equalBytes(o.signingKey, signer) && equalBytes(o.nodeId, p.nodeId));
  if (!owner) invalidToken();
  return {
    kind: p.kind,
    network: network.slice(),
    nodeId: p.nodeId,
    nodeKey: owner.noiseKey,
    expiresMs: p.expiresMs,
    inviteKey: p.inviteKey,
    shareId: p.shareId,
    grantee: p.grantee,
    grant: p.grant,
    anonymous: p.anonymous,
  };
}
