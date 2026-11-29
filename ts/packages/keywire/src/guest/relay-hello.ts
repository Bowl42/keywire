import { create, toBinary } from "@bufbuild/protobuf";
import { ed25519 } from "@noble/curves/ed25519.js";
import { resolveDomain } from "../domain.ts";
import { type GuestHello, GuestHelloSchema, TokenKind } from "../gen/keywire/v1/guest_pb.ts";
import { RelayHelloSchema } from "../gen/keywire/v1/relay_pb.ts";
import { tokenWire, verifyToken } from "../token.ts";
import { equalBytes } from "./equal-bytes.ts";
import { checkInviteKey, inviteMessage } from "./hello.ts";

export function guestRelayHello(
  guest: GuestHello,
  encoded: Uint8Array,
  network: Uint8Array,
  node: Uint8Array,
  binding: Uint8Array,
  inviteSeed?: Uint8Array,
  noiseKey?: Uint8Array,
  domain?: string,
): Uint8Array<ArrayBuffer> {
  // The relay receives exactly one authorization mode, never device records.
  if (guest.share) throw new Error("keywire: relay guest already has a share");
  const token = verifyToken(encoded, network, Date.now(), domain);
  if (!equalBytes(token.nodeKey, node)) throw new Error("keywire: invalid guest node");
  const anonymous = guest.network.length === 0;
  const identity = anonymous ? noiseKey : guest.network;
  if (identity?.length !== 32 || (anonymous && guest.records.length))
    throw new Error("keywire: invalid relay guest identity");
  const wire = tokenWire(encoded);
  const hello = create(RelayHelloSchema, {
    guest: create(GuestHelloSchema, { network: guest.network, records: guest.records }),
  });
  if (token.kind === TokenKind.INVITE) {
    if (!inviteSeed) throw new Error("keywire: invite key required");
    checkInviteKey(inviteSeed, token.inviteKey);
    hello.invite = wire;
    hello.inviteSignature = ed25519.sign(
      inviteMessage(`${resolveDomain(domain)} invite relay v1`, binding, identity),
      inviteSeed,
    );
  } else {
    if (inviteSeed || token.anonymous !== anonymous || !equalBytes(token.grantee, identity))
      throw new Error("keywire: invalid relay share");
    hello.guest!.share = wire;
  }
  return toBinary(RelayHelloSchema, hello);
}
