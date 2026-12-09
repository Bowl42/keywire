import { type Conn, type DialOptions, dialPath, limitsOf, openServiceStream } from "./conn.ts";
import { KeywireError } from "./errors.ts";
import { FramedStream } from "./framed-stream.ts";
import { ForwardStatus } from "./gen/keywire/v1/forward_pb.ts";
import { CODE_CANCEL } from "./mux/frame.ts";
import type { Bytes } from "./noise/crypto.ts";
import { maxOwners } from "./roster/limits.ts";

// forwardError is the error for a forwarding Node's or a relay's status
// for a forward to target, a device's key or a Node's id, as Go's
// forwardError.
export function forwardError(status: number, target: Bytes): Error {
  const where = `forwarding to ${hex(target)}`;
  switch (status) {
    case ForwardStatus.NOT_ADMITTED:
      return new KeywireError("not-admitted", where);
    case ForwardStatus.UNREACHABLE:
      return new KeywireError("unreachable", where);
    case ForwardStatus.BUSY:
      return new KeywireError("busy", where);
    case ForwardStatus.REFUSED:
      return new KeywireError("refused", where);
    default:
      return new Error(`keywire: ${where}: unknown status ${status}`);
  }
}

const hex = (b: Bytes) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

// dialVia connects to the device with key opts.remote, owner Node or
// member, through conn, a connection to a forwarding Node that no Node
// forwarded. The Node names the target by that key; the connection is
// made end to end with it.
export async function dialVia(conn: Conn, opts: DialOptions): Promise<Conn> {
  if (opts.remote.length !== 32) throw new Error("keywire: forward needs a 32-byte remote key");
  const path = await forwardPath(conn, opts.remote, opts);
  return dialPath(path, opts, "forwarded peer");
}

// dialViaRelay connects to the owner Node node (its 16-byte id in the
// roster) through conn, a session with a relay it registers at, end to end
// with opts.remote, the key this device's roster has for node.
export async function dialViaRelay(conn: Conn, node: Bytes, opts: DialOptions): Promise<Conn> {
  if (node.length !== 16 || opts.remote.length !== 32)
    throw new Error("keywire: a relay forward needs a 16-byte node id and a 32-byte remote key");
  const path = await forwardPath(conn, node, opts);
  return dialPath(path, opts, "relayed peer");
}

// forwardPath asks conn's peer to forward to target: a 32-byte key to a
// Node, a 16-byte Node id to a relay. It returns the path to the target
// once the forwarder answers OK.
export async function forwardPath(
  conn: Conn,
  target: Bytes,
  opts: Pick<DialOptions, "limits" | "signal">,
): Promise<FramedStream> {
  if (target.length !== 16 && target.length !== 32)
    throw new Error("keywire: a forward names a 32-byte key or a 16-byte node id");
  opts.signal?.throwIfAborted();
  const stream = openServiceStream(conn, 2);
  const abort = () => stream.reset(CODE_CANCEL);
  opts.signal?.addEventListener("abort", abort, { once: true });
  const limits = limitsOf(opts);
  const timer = setTimeout(() => stream.reset(CODE_CANCEL), limits.handshakeTimeoutMs);
  try {
    await stream.write(target);
    const reply = await stream.read();
    if (reply?.length !== 1) throw new Error("keywire: invalid forward status");
    if (reply[0] !== ForwardStatus.OK) throw forwardError(reply[0]!, target);
    clearTimeout(timer);
    opts.signal?.throwIfAborted();
    // It carries a whole connection.
    stream.keep();
    return new FramedStream(stream);
  } catch (e) {
    stream.reset(CODE_CANCEL);
    throw e;
  } finally {
    clearTimeout(timer);
    opts.signal?.removeEventListener("abort", abort);
  }
}

// dialMember connects to the member opts.remote, a device that is no Node
// and so has no address, through a Node that holds a connection to it, as
// Go's dialMember. It asks every Node of vias at once, at most maxOwners,
// for a forward, and dials through the first that answers OK: the streams
// of later ones are reset before they carry a handshake, and one handshake
// runs, on the winner's. It resolves with the connection and the carrier it
// took; it rejects with "unreachable", wrapping why the last Node failed.
export async function dialMember(
  vias: Conn[],
  opts: DialOptions,
): Promise<{ conn: Conn; carrier: Conn }> {
  if (opts.remote.length !== 32) throw new Error("keywire: forward needs a 32-byte remote key");
  vias = vias.slice(0, maxOwners);
  if (vias.length === 0)
    throw new KeywireError(
      "unreachable",
      `${hex(opts.remote)}: connected to no Node to forward through`,
    );
  opts.signal?.throwIfAborted();
  const asking = new AbortController();
  const stop = () => asking.abort(opts.signal?.reason);
  opts.signal?.addEventListener("abort", stop, { once: true });
  let won: { path: FramedStream; carrier: Conn };
  try {
    won = await new Promise((resolve, reject) => {
      let remaining = vias.length;
      let last: unknown;
      let done = false;
      for (const via of vias) {
        forwardPath(via, opts.remote, { ...opts, signal: asking.signal }).then(
          (path) => {
            // A later Node's stream is reset before it carries a handshake.
            if (done) return path.close();
            done = true;
            asking.abort();
            resolve({ path, carrier: via });
          },
          (error: unknown) => {
            last = error;
            if (--remaining === 0 && !done) {
              done = true;
              reject(
                opts.signal?.aborted
                  ? opts.signal.reason
                  : new KeywireError("unreachable", hex(opts.remote), last),
              );
            }
          },
        );
      }
    });
  } finally {
    opts.signal?.removeEventListener("abort", stop);
  }
  return { conn: await dialPath(won.path, opts, "forwarded peer"), carrier: won.carrier };
}
