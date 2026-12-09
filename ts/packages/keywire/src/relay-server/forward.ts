import { bytesToHex } from "@noble/hashes/utils.js";
import { openServiceStream } from "../conn.ts";
import { ForwardStatus } from "../gen/keywire/v1/forward_pb.ts";
import { CODE_CANCEL } from "../mux/frame.ts";
import type { Stream } from "../mux/stream.ts";
import type { Bytes } from "../noise/crypto.ts";
import { readAtLeast, SERVICE_TIMEOUT_MS } from "./service-read.ts";
import type { RelayCore, SessionState } from "./session.ts";

// forwardService joins a forward from s (service 2) to the Node it names.
export function forwardService(relay: RelayCore, s: SessionState): (st: Stream) => void {
  return (st) => {
    if (relay.closed) {
      st.reset(CODE_CANCEL);
      return;
    }
    const limit = s.peer.guest?.pairing ? 1 : relay.limits.forwardsPerSession;
    if (s.forwards >= limit) {
      relay.log("forward limit", s.network);
      st.replyAndClose(ForwardStatus.BUSY);
      return;
    }
    s.forwards++;
    void forward(relay, s, st).finally(() => s.forwards--);
  };
}

async function forward(relay: RelayCore, s: SessionState, st: Stream): Promise<void> {
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    st.reset(CODE_CANCEL);
  }, SERVICE_TIMEOUT_MS);
  const reply = (status: ForwardStatus) => {
    clearTimeout(timer);
    st.replyAndClose(status);
  };
  let head: Bytes;
  try {
    head = await readAtLeast(st, 16);
  } catch {
    clearTimeout(timer);
    st.reset(CODE_CANCEL);
    return;
  }
  const node = bytesToHex(head.subarray(0, 16));
  const rest = head.subarray(16);
  const guest = s.peer.guest;
  if (guest && node !== guest.node) return reply(ForwardStatus.REFUSED);
  const target = relay.node(s.network, node);
  if (!target) return reply(ForwardStatus.UNREACHABLE);
  if (target.incoming >= relay.limits.forwardsPerNode) return reply(ForwardStatus.BUSY);
  target.incoming++;
  try {
    const service = guest?.knock ? 5 : guest?.pairing ? 4 : 3;
    let path: Stream;
    try {
      path = openServiceStream(target.conn, service);
    } catch {
      return reply(ForwardStatus.UNREACHABLE);
    }
    let written = true;
    try {
      await st.write(Uint8Array.of(ForwardStatus.OK));
    } catch {
      written = false;
    }
    clearTimeout(timer);
    if (!written || timedOut) {
      path.reset(CODE_CANCEL);
      st.reset(CODE_CANCEL);
      return;
    }
    // Both legs carry a whole connection between two devices: neither
    // session ends for silence before keptIdleTimeoutMs while they do.
    st.keep();
    path.keep();
    await pipe(st, path, rest);
  } finally {
    target.incoming--;
  }
}

// pipe copies both ways, each write waiting for the mux's credit, until
// either side ends; then it resets both.
async function pipe(a: Stream, b: Stream, first: Bytes): Promise<void> {
  const copy = async (src: Stream, dst: Stream, head?: Bytes) => {
    if (head?.length) await dst.write(head);
    for (let chunk = await src.read(); chunk !== null; chunk = await src.read()) {
      await dst.write(chunk);
    }
  };
  const both = [copy(a, b, first), copy(b, a)].map((p) => p.catch(() => {}));
  await Promise.race(both);
  a.reset(CODE_CANCEL);
  b.reset(CODE_CANCEL);
  await Promise.all(both);
}
