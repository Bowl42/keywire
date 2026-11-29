import { limitsOf, MAX_BUFFERED } from "./conn.ts";
import { forwardPath } from "./forward.ts";
import { TokenKind } from "./gen/keywire/v1/guest_pb.ts";
import { equalBytes } from "./guest/equal-bytes.ts";
import { checkInviteKey } from "./guest/hello.ts";
import { guestRelayHello } from "./guest/relay-hello.ts";
import { dialGuestPath, type GuestDialOptions, type GuestIdentity, guestHello } from "./guest.ts";
import type { GuestConn } from "./guest-conn.ts";
import { dialRelayPath } from "./relay.ts";
import { relayNetworkUrl } from "./relay-url.ts";
import { verifyToken } from "./token.ts";
import { checkUrl } from "./urls.ts";
import { WsPath } from "./ws.ts";

export type GuestRelayOptions = Omit<
  GuestDialOptions,
  "share" | "anonymous" | "guestNetwork" | "roster"
> &
  GuestIdentity & {
    // token is a share, or an invite, that the Node signed; the relay
    // checks it before it forwards.
    token: Uint8Array;
    // inviteSeed is the invite key's 32-byte Ed25519 seed, required for an
    // invite and refused for a share.
    inviteSeed?: Uint8Array;
  };

export async function dialGuestRelay(url: string, opts: GuestRelayOptions): Promise<GuestConn> {
  checkUrl(url);
  const token = verifyToken(opts.token, opts.network, Date.now(), opts.domain);
  if (!equalBytes(token.nodeKey, opts.remote)) throw new Error("keywire: invalid guest node");
  if (token.kind === TokenKind.INVITE) {
    if (!opts.inviteSeed) throw new Error("keywire: invite key required");
    checkInviteKey(opts.inviteSeed, token.inviteKey);
  } else if (
    opts.inviteSeed ||
    token.anonymous !== (opts.anonymous === true) ||
    !equalBytes(token.grantee, opts.anonymous ? opts.keypair.publicKey : opts.guestNetwork)
  ) {
    throw new Error("keywire: invalid relay share");
  }
  const guestOpts = token.kind === TokenKind.SHARE ? { ...opts, share: opts.token } : opts;
  const hello = guestHello(opts);
  const limits = limitsOf(opts);
  const path = await WsPath.open(
    relayNetworkUrl(url, opts.network),
    MAX_BUFFERED,
    limits.handshakeTimeoutMs,
    opts.signal,
  );
  const via = await dialRelayPath(
    path,
    opts,
    (binding) =>
      guestRelayHello(
        hello,
        opts.token,
        opts.network,
        opts.remote,
        binding,
        opts.inviteSeed,
        opts.keypair.publicKey,
        opts.domain,
      ),
    url,
  );
  try {
    const forwarded = await forwardPath(via, token.nodeId.slice(), opts);
    const conn = await dialGuestPath(forwarded, guestOpts);
    void conn.closed.then(() => via.close());
    void via.closed.then(() => conn.close());
    return conn;
  } catch (error) {
    via.close();
    throw error;
  }
}
