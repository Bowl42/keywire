import { create, toBinary } from "@bufbuild/protobuf";
import {
  Conn,
  checkCredentials,
  type DialOptions,
  limitsOf,
  MAX_BUFFERED,
  relayPrologue,
} from "./conn.ts";
import { failedWith } from "./errors.ts";
import { RelayHelloSchema, RelayWelcomeSchema } from "./gen/keywire/v1/relay_pb.ts";
import type { MsgPath } from "./msg-path.ts";
import { concat } from "./noise/crypto.ts";
import { Handshake } from "./noise/handshake.ts";
import { relayNetworkUrl } from "./relay-url.ts";
import { decode } from "./strict-proto.ts";
import { checkUrl } from "./urls.ts";
import { WsPath } from "./ws.ts";

// RelayOptions say which relay session dialRelay opens, and as what: the
// relay serves every application, and proves its own key, so neither app
// nor remote is given.
export type RelayOptions = Omit<DialOptions, "remote" | "app">;

// The relay proves possession of its static key. Roster authentication of
// the target Node happens separately, inside dialViaRelay's end-to-end IK.
export async function dialRelay(url: string, opts: RelayOptions): Promise<Conn> {
  checkUrl(url);
  if (opts.network.length !== 32) throw new Error("keywire: network id must be 32 bytes");
  checkCredentials(opts.credentials);
  const hello = toBinary(
    RelayHelloSchema,
    create(RelayHelloSchema, { records: opts.credentials ?? [] }),
  );
  const limits = limitsOf(opts);
  const path = await WsPath.open(
    relayNetworkUrl(url, opts.network),
    MAX_BUFFERED,
    limits.handshakeTimeoutMs,
    opts.signal,
  );
  return dialRelayPath(path, opts, () => hello, url);
}

export async function dialRelayPath(
  path: MsgPath,
  opts: RelayOptions,
  hello: (binding: Uint8Array) => Uint8Array<ArrayBuffer>,
  where = "peer",
): Promise<Conn> {
  const limits = limitsOf(opts);
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    path.close();
  }, limits.handshakeTimeoutMs);
  const abort = () => path.close();
  opts.signal?.addEventListener("abort", abort, { once: true });
  try {
    opts.signal?.throwIfAborted();
    const hs = await Handshake.create({
      pattern: "XX",
      initiator: true,
      prologue: relayPrologue(opts.network, 4),
      static: opts.keypair,
    });
    path.send(concat(Uint8Array.of(1, 4), opts.network, await hs.writeMessage(new Uint8Array(0))));
    // The welcome is empty, and must decode in the one strict form.
    decode(RelayWelcomeSchema, await hs.readMessage(await path.read()));
    const third = await hs.writeMessage(hello(hs.binding));
    opts.signal?.throwIfAborted();
    if (timedOut) throw new Error("handshake timed out");
    path.send(third);
    return new Conn(path, hs, hs.remoteStatic!, limits);
  } catch (error) {
    path.close();
    const reason = timedOut ? "handshake timed out" : (error as Error).message;
    throw failedWith(`keywire: handshake with relay ${where} failed: ${reason}`, error);
  } finally {
    clearTimeout(timer);
    opts.signal?.removeEventListener("abort", abort);
  }
}
