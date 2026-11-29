import { create, toBinary } from "@bufbuild/protobuf";
import { ed25519 } from "@noble/curves/ed25519.js";
import { type Conn, openServiceStream } from "../conn.ts";
import { resolveDomain } from "../domain.ts";
import { KeywireError } from "../errors.ts";
import {
  InviteAcceptedSchema,
  InviteAcceptSchema,
  InviteStatus,
  TokenKind,
  TokenSchema,
} from "../gen/keywire/v1/guest_pb.ts";
import { CODE_CANCEL } from "../mux/frame.ts";
import { maxEnvelopeSize, minEnvelopeSize } from "../roster/limits.ts";
import { decode } from "../strict-proto.ts";
import { tokenWire, verifyToken } from "../token.ts";
import { equalBytes } from "./equal-bytes.ts";
import { checkInviteKey, inviteMessage } from "./hello.ts";
import { InviteFrames } from "./invite-frame.ts";

export interface InviteOptions {
  // data is what the application has the guest bring, at most
  // MAX_INVITE_DATA bytes. keywire only bounds it: the Node hands it to the
  // application deciding the redemption.
  data?: Uint8Array;
  // nameRecords prove the guest Network's name, at most
  // MAX_NAME_RECORDS, from a Network guest only:
  // roster.nameProof(keypair.publicKey, MAX_NAME_RECORDS) gives them. The
  // Node hands the name to the application, and refuses the redemption if
  // they do not prove it.
  nameRecords?: Uint8Array[];
  // signal aborts the redemption while it is in progress.
  signal?: AbortSignal;
}

// MAX_INVITE_DATA bounds InviteOptions.data, in bytes.
export const MAX_INVITE_DATA = 1024;

// MAX_NAME_RECORDS bounds InviteOptions.nameRecords.
export const MAX_NAME_RECORDS = 4;

// validInviteOptions says whether opts may be sent by a guest, anonymous
// or not, before the one attempt is spent.
export function validInviteOptions(opts: InviteOptions, anonymous: boolean): boolean {
  const records = opts.nameRecords ?? [];
  return (
    (opts.data?.length ?? 0) <= MAX_INVITE_DATA &&
    (records.length === 0 ||
      (!anonymous &&
        records.length <= MAX_NAME_RECORDS &&
        records.every((r) => r.length >= minEnvelopeSize && r.length <= maxEnvelopeSize)))
  );
}

export interface GuestBinding {
  domain?: string;
  network: Uint8Array;
  identity: Uint8Array;
  anonymous: boolean;
  hash: Uint8Array;
}

export async function redeemInvite(
  conn: Conn,
  binding: GuestBinding,
  encoded: Uint8Array,
  seed: Uint8Array,
  opts: InviteOptions,
): Promise<Uint8Array> {
  opts.signal?.throwIfAborted();
  const data = opts.data ?? new Uint8Array();
  if (!validInviteOptions(opts, binding.anonymous)) throw new KeywireError("refused");
  const invite = verified(encoded, binding.network, binding.domain);
  if (invite.kind !== TokenKind.INVITE || !equalBytes(invite.nodeKey, conn.peer))
    throw new KeywireError("refused");
  try {
    checkInviteKey(seed, invite.inviteKey);
  } catch {
    throw new KeywireError("refused");
  }
  const request = toBinary(
    InviteAcceptSchema,
    create(InviteAcceptSchema, {
      invite: tokenWire(encoded),
      signature: ed25519.sign(
        inviteMessage(`${resolveDomain(binding.domain)} invite v1`, binding.hash, binding.identity),
        seed,
      ),
      nameRecords: opts.nameRecords ?? [],
      data,
    }),
  );
  const stream = openServiceStream(conn, 4);
  const abort = () => stream.reset(CODE_CANCEL);
  const timer = setTimeout(abort, 5000);
  opts.signal?.addEventListener("abort", abort, { once: true });
  try {
    opts.signal?.throwIfAborted();
    const frames = new InviteFrames(stream);
    await frames.write(request);
    const response = decode(InviteAcceptedSchema, await frames.read());
    if (response.status === InviteStatus.BUSY) throw new KeywireError("busy");
    if (response.status !== InviteStatus.ACCEPTED || !response.share)
      throw new KeywireError("refused");
    const encoded = toBinary(TokenSchema, response.share);
    const share = verified(encoded, binding.network, binding.domain);
    if (
      share.kind !== TokenKind.SHARE ||
      share.anonymous !== binding.anonymous ||
      !equalBytes(share.nodeKey, conn.peer) ||
      !equalBytes(share.nodeId, invite.nodeId) ||
      !equalBytes(share.shareId, invite.shareId) ||
      !equalBytes(share.grantee, binding.identity)
    )
      throw new KeywireError("refused");
    return encoded;
  } finally {
    clearTimeout(timer);
    opts.signal?.removeEventListener("abort", abort);
    stream.reset(CODE_CANCEL);
  }
}

function verified(encoded: Uint8Array, network: Uint8Array, domain?: string) {
  try {
    return verifyToken(encoded, network, Date.now(), domain);
  } catch {
    throw new KeywireError("refused");
  }
}
