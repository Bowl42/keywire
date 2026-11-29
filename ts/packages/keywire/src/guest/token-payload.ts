import { KeywireError } from "../errors.ts";
import { TokenKind, TokenPayloadSchema } from "../gen/keywire/v1/guest_pb.ts";
import { validSigningKey } from "../roster/verify.ts";
import { decode } from "../strict-proto.ts";

export function invalidToken(): never {
  throw new KeywireError("invalid-token");
}

// Scan the signed bytes: protobuf decoding alone accepts ambiguous encodings.
export function tokenPayload(bytes: Uint8Array) {
  let offset = 0;
  function varint(): bigint {
    let value = 0n;
    for (let i = 0; i < 10; i++) {
      const c = bytes[offset++];
      if (c === undefined || (i === 9 && c > 1)) invalidToken();
      value |= BigInt(c & 127) << BigInt(7 * i);
      if (c < 128) {
        if (i > 0 && c === 0) invalidToken();
        return value;
      }
    }
    return invalidToken();
  }
  let last = 0;
  let seen = 0;
  while (offset < bytes.length) {
    const tag = varint();
    const field = Number(tag >> 3n);
    if (field < 1 || field > 8 || field <= last) invalidToken();
    last = field;
    seen |= 1 << field;
    const integer = field === 1 || field === 3 || field === 8;
    if ((tag & 7n) !== (integer ? 0n : 2n)) invalidToken();
    const value = varint();
    if (value === 0n) invalidToken();
    if (integer) {
      if (value > (1n << 63n) - 1n || (field === 1 && value > 2n) || (field === 8 && value !== 1n))
        invalidToken();
    } else {
      if (value > BigInt(bytes.length - offset)) invalidToken();
      offset += Number(value);
    }
  }
  const p = decode(TokenPayloadSchema, bytes);
  if (p.nodeId.length !== 16 || p.shareId.length !== 16 || !p.grant.length || p.grant.length > 4096)
    invalidToken();
  switch (p.kind) {
    case TokenKind.INVITE:
      if (
        p.expiresMs <= 0n ||
        p.inviteKey.length !== 32 ||
        !validSigningKey(p.inviteKey) ||
        seen & ((1 << 6) | (1 << 8))
      )
        invalidToken();
      break;
    case TokenKind.SHARE:
      if (seen & (1 << 4) || p.grantee.length !== 32) invalidToken();
      break;
    default:
      invalidToken();
  }
  return p;
}
