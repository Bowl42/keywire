import { create, toBinary } from "@bufbuild/protobuf";
import {
  compressionModeOf,
  type DialOptions,
  limitsOf,
  localFeatures,
  MAX_BUFFERED,
  prologue,
} from "./conn.ts";
import { resolveDomain } from "./domain.ts";
import { failedWith, KeywireError } from "./errors.ts";
import { type GuestHello, GuestHelloSchema, GuestReplySchema } from "./gen/keywire/v1/guest_pb.ts";
import { checkGuestHello } from "./guest/hello.ts";
import { startRevocationPush } from "./guest/revocations.ts";
import { GuestConn } from "./guest-conn.ts";
import type { MsgPath } from "./msg-path.ts";
import { concat } from "./noise/crypto.ts";
import { Handshake } from "./noise/handshake.ts";
import type { Roster } from "./roster/state.ts";
import { decode } from "./strict-proto.ts";
import { tokenWire } from "./token.ts";
import { checkUrl } from "./urls.ts";
import { WsPath } from "./ws.ts";

// GuestIdentity is who a guest is: a device of another Network, which
// proves it with that Network's roster (guestNetwork, its 32-byte id, and
// roster, which admits keypair), or an anonymous device, which proves only
// its static key.
export type GuestIdentity =
  | { anonymous: true; guestNetwork?: never; roster?: never }
  | { anonymous?: false; guestNetwork: Uint8Array; roster: Roster };

// GuestDialOptions say whom dialGuest connects to, and as what guest:
// network is the serving Network, and remote its Node's static key.
export type GuestDialOptions = Omit<DialOptions, "credentials"> &
  GuestIdentity & {
    // share is a share token the Node signed for this guest. Without one,
    // the connection may only redeem an invite (GuestConn.acceptInvite).
    share?: Uint8Array;
  };

export function guestHello(opts: GuestDialOptions) {
  const now = Date.now();
  const hello = create(GuestHelloSchema, {
    network: opts.anonymous ? new Uint8Array() : opts.guestNetwork,
    records: opts.anonymous ? [] : opts.roster.credentials(opts.keypair.publicKey, now),
    share: opts.share ? tokenWire(opts.share) : undefined,
    features: localFeatures(opts),
  });
  checkGuestHello(hello, opts.network, opts.keypair.publicKey, opts.remote, now, opts.domain);
  return hello;
}

export async function dialGuest(url: string, opts: GuestDialOptions): Promise<GuestConn> {
  checkUrl(url);
  const hello = guestHello(opts);
  const limits = limitsOf(opts);
  const path = await WsPath.open(url, MAX_BUFFERED, limits.handshakeTimeoutMs, opts.signal);
  return dialGuestPath(path, opts, hello);
}

export async function dialGuestPath(
  path: MsgPath,
  opts: GuestDialOptions,
  hello?: GuestHello,
): Promise<GuestConn> {
  const limits = limitsOf(opts);
  // A Network guest with a share pushes its roster's revocations, and
  // again as the roster changes (spec/guest.md); it watches the roster
  // from before the handshake, so no change is missed.
  let changed = () => {};
  let unwatch = () => {};
  try {
    if (opts.share && !opts.anonymous) unwatch = opts.roster.watch(() => changed());
  } catch (error) {
    path.close();
    throw error;
  }
  const timer = setTimeout(() => path.close(), limits.handshakeTimeoutMs);
  const abort = () => path.close();
  opts.signal?.addEventListener("abort", abort, { once: true });
  let pushing = false;
  try {
    opts.signal?.throwIfAborted();
    hello ??= guestHello(opts);
    const hs = await Handshake.create({
      pattern: "IK",
      initiator: true,
      prologue: prologue(opts.app, opts.network, 5),
      static: opts.keypair,
      remoteStatic: opts.remote,
    });
    path.send(
      concat(Uint8Array.of(1, 5), await hs.writeMessage(toBinary(GuestHelloSchema, hello))),
    );
    const reply = decode(GuestReplySchema, await hs.readMessage(await path.read()));
    if (reply.shareEnded) throw new KeywireError("share-ended");
    // A Node states its features only to a guest that stated some.
    if (reply.features && !hello.features) {
      throw new Error("keywire: handshake failed: features to a guest that stated none");
    }
    const features = hello.features & reply.features;
    opts.signal?.throwIfAborted();
    const conn = new GuestConn(
      path,
      hs,
      opts.remote,
      limits,
      {
        domain: resolveDomain(opts.domain),
        network: opts.network,
        identity: opts.anonymous ? opts.keypair.publicKey : opts.guestNetwork,
        anonymous: opts.anonymous === true,
        hash: hs.hash,
      },
      hello.share !== undefined,
      features,
      opts.compression,
      compressionModeOf(opts),
    );
    if (opts.share && !opts.anonymous) {
      const push = startRevocationPush(conn, opts.roster, unwatch);
      changed = () => push.changed();
      pushing = true;
    }
    return conn;
  } catch (error) {
    path.close();
    if (error instanceof KeywireError && error.code === "share-ended") throw error;
    throw failedWith(`keywire: guest handshake failed: ${(error as Error).message}`, error);
  } finally {
    clearTimeout(timer);
    opts.signal?.removeEventListener("abort", abort);
    if (!pushing) unwatch();
  }
}
