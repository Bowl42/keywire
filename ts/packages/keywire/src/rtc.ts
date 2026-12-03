import {
  type AcceptOptions,
  acceptPath,
  type Conn,
  type DialOptions,
  dialPath,
  MAX_BUFFERED,
  openServiceStream,
  registerService,
} from "./conn.ts";
import { FramedStream } from "./framed-stream.ts";
import type { MsgPath } from "./msg-path.ts";
import { CODE_CANCEL } from "./mux/frame.ts";
import type { Stream } from "./mux/stream.ts";
import type { Bytes } from "./noise/crypto.ts";

const RTC_SERVICE = 7;
const MAX_SDP = 16 << 10;
// An offer waits this long for its candidates; those on this device's own
// network come first.
const GATHER_WAIT_MS = 2_000;
// Once one STUN server has said where this device's packets come from,
// others are waited for only this long: one that never answers, as at a
// Relay behind a proxy that carries only TCP, would hold up every path.
const GATHER_AFTER_REFLEXIVE_MS = 250;
const SETUP_TIMEOUT_MS = 15_000;
// MAX_SETUPS bounds the offers a device answers at once.
export const MAX_RTC_SETUPS = 16;
// STUN_PORT is the UDP port at which a Relay answers STUN, on its own host.
const STUN_PORT = 3478;

export interface RtcOptions extends DialOptions {
  // relays are the URLs of Relays whose STUN servers find this device's
  // addresses beyond its NAT.
  relays?: readonly string[];
  // stun are the host:port addresses of other STUN servers to ask.
  stun?: readonly string[];
}

// stunServers are the STUN servers of relays, at each one's host, and then
// the others.
function stunServers(relays: readonly string[], others: readonly string[]): RTCIceServer[] {
  const urls = new Set<string>();
  for (const raw of relays) {
    let host: string;
    try {
      host = new URL(raw).hostname;
    } catch {
      continue;
    }
    if (!host) continue;
    urls.add(`stun:${host}:${STUN_PORT}`);
  }
  for (const addr of others) urls.add(`stun:${addr}`);
  return urls.size ? [{ urls: [...urls] }] : [];
}

// dialRtc connects peer to peer to the device at the other end of conn,
// which carries the offer and answer; the path is then dialed as any other.
export async function dialRtc(conn: Conn, opts: RtcOptions): Promise<Conn> {
  const path = await offerRtc(conn, opts);
  return dialPath(path, opts, "peer-to-peer path");
}

async function offerRtc(
  conn: Conn,
  opts: Pick<RtcOptions, "signal" | "relays" | "stun">,
): Promise<RtcPath> {
  opts.signal?.throwIfAborted();
  if (typeof RTCPeerConnection === "undefined") throw new Error("keywire: no WebRTC");
  const pc = new RTCPeerConnection({ iceServers: stunServers(opts.relays ?? [], opts.stun ?? []) });
  const dc = pc.createDataChannel("keywire", { negotiated: true, id: 0 });
  dc.binaryType = "arraybuffer";
  const signaling = new FramedStream(openServiceStream(conn, RTC_SERVICE));
  let cancel = () => {};
  const cancelled = new Promise<never>((_, reject) => {
    cancel = () =>
      reject(
        new Error(
          `keywire: peer-to-peer path cancelled (ICE ${pc.iceConnectionState}, connection ${pc.connectionState}, gathering ${pc.iceGatheringState})`,
        ),
      );
  });
  const timer = setTimeout(cancel, SETUP_TIMEOUT_MS);
  opts.signal?.addEventListener("abort", cancel, { once: true });
  const setup = async () => {
    await pc.setLocalDescription(await pc.createOffer());
    await gathered(pc);
    const offer = new TextEncoder().encode(pc.localDescription!.sdp);
    if (offer.length > MAX_SDP) throw new Error("keywire: offer too large");
    signaling.send(offer);
    const answer = await signaling.read();
    if (answer.length > MAX_SDP) throw new Error("keywire: answer too large");
    await pc.setRemoteDescription({ type: "answer", sdp: new TextDecoder().decode(answer) });
    await opened(dc);
  };
  try {
    const run = setup();
    run.catch(() => {});
    await Promise.race([run, cancelled]);
    return new RtcPath(pc, dc, MAX_BUFFERED);
  } catch (e) {
    dc.close();
    pc.close();
    throw e;
  } finally {
    clearTimeout(timer);
    opts.signal?.removeEventListener("abort", cancel);
    signaling.close();
  }
}

// RtcAnswerOptions say how a device answers offers of peer-to-peer paths.
export interface RtcAnswerOptions extends Omit<AcceptOptions, "remote" | "signal"> {
  // relays and stun find this device's addresses beyond its NAT, as for
  // an offer.
  relays?: readonly string[];
  stun?: readonly string[];
  // setups counts the offers being answered, shared by all of a device's
  // connections: at most MAX_RTC_SETUPS at once.
  setups: { active: number };
}

// serveRtc answers, one at a time, the offers of a peer-to-peer path that
// conn's peer makes over conn, while opts().roster admits it, and passes
// each connection the peer then dials over such a path to accepted. Offers
// it does not take, as where there is no WebRTC, are reset.
export function serveRtc(
  conn: Conn,
  opts: () => RtcAnswerOptions,
  accepted: (conn: Conn) => void,
): void {
  let busy = false;
  registerService(conn, RTC_SERVICE, (stream) => {
    const o = opts();
    if (
      busy ||
      typeof RTCPeerConnection === "undefined" ||
      o.setups.active >= MAX_RTC_SETUPS ||
      !o.roster.admitted(conn.peer, Date.now())
    ) {
      stream.reset(CODE_CANCEL);
      return;
    }
    busy = true;
    o.setups.active++;
    answerRtc(conn, stream, o)
      .then(accepted, () => {})
      .finally(() => {
        busy = false;
        o.setups.active--;
      });
  });
}

// answerRtc answers the offer on stream and takes, over the path it makes,
// a connection from conn's peer alone, all within the setup's bound.
async function answerRtc(conn: Conn, stream: Stream, opts: RtcAnswerOptions): Promise<Conn> {
  const signaling = new FramedStream(stream);
  const pc = new RTCPeerConnection({ iceServers: stunServers(opts.relays ?? [], opts.stun ?? []) });
  const dc = pc.createDataChannel("keywire", { negotiated: true, id: 0 });
  dc.binaryType = "arraybuffer";
  const setup = new AbortController();
  const timer = setTimeout(() => setup.abort(), SETUP_TIMEOUT_MS);
  const cancelled = new Promise<never>((_, reject) => {
    setup.signal.addEventListener("abort", () =>
      reject(new Error("keywire: peer-to-peer path cancelled")),
    );
  });
  cancelled.catch(() => {});
  let path: RtcPath | undefined;
  try {
    const answer = async () => {
      const offer = await signaling.read();
      if (offer.length > MAX_SDP) throw new Error("keywire: offer too large");
      await pc.setRemoteDescription({ type: "offer", sdp: new TextDecoder().decode(offer) });
      await pc.setLocalDescription(await pc.createAnswer());
      await gathered(pc);
      const sdp = new TextEncoder().encode(pc.localDescription!.sdp);
      if (sdp.length > MAX_SDP) throw new Error("keywire: answer too large");
      signaling.send(sdp);
      await opened(dc);
    };
    const run = answer();
    run.catch(() => {});
    await Promise.race([run, cancelled]);
    path = new RtcPath(pc, dc, MAX_BUFFERED);
    return await acceptPath(path, { ...opts, remote: conn.peer, signal: setup.signal });
  } catch (e) {
    if (path) path.close();
    else {
      dc.close();
      pc.close();
    }
    throw e;
  } finally {
    clearTimeout(timer);
    signaling.close();
  }
}

function gathered(pc: RTCPeerConnection): Promise<void> {
  return new Promise((resolve) => {
    const deadline = Date.now() + GATHER_WAIT_MS;
    const done = () => {
      clearTimeout(timer);
      pc.removeEventListener("icegatheringstatechange", check);
      pc.removeEventListener("icecandidate", candidate);
      resolve();
    };
    const check = () => {
      if (pc.iceGatheringState === "complete") done();
    };
    const candidate = (event: RTCPeerConnectionIceEvent) => {
      if (event.candidate?.type !== "srflx") return;
      pc.removeEventListener("icecandidate", candidate);
      clearTimeout(timer);
      timer = setTimeout(done, Math.min(GATHER_AFTER_REFLEXIVE_MS, deadline - Date.now()));
    };
    let timer = setTimeout(done, GATHER_WAIT_MS);
    pc.addEventListener("icegatheringstatechange", check);
    pc.addEventListener("icecandidate", candidate);
    check();
  });
}

function opened(dc: RTCDataChannel): Promise<void> {
  return new Promise((resolve, reject) => {
    if (dc.readyState === "open") return resolve();
    dc.onopen = () => resolve();
    dc.onclose = () => reject(new Error("keywire: peer-to-peer path closed"));
  });
}

// RtcPath carries one message per data channel message. Incoming bytes
// beyond maxBuffered fail the path instead of growing without bound.
class RtcPath implements MsgPath {
  readonly webrtc = true;
  #inbox: Bytes[] = [];
  #buffered = 0;
  #waiter: (() => void) | undefined;
  #err: Error | undefined;
  #onError: (err: Error) => void = () => {};

  constructor(
    private readonly pc: RTCPeerConnection,
    private readonly dc: RTCDataChannel,
    maxBuffered: number,
  ) {
    dc.onmessage = (e: MessageEvent) => {
      if (!(e.data instanceof ArrayBuffer)) return this.#fail(new Error("rtc: text message"));
      const b = new Uint8Array(e.data);
      this.#buffered += b.length;
      if (this.#buffered > maxBuffered)
        return this.#fail(new Error("rtc: peer exceeded buffer limit"));
      this.#inbox.push(b);
      this.#wake();
    };
    dc.onclose = () => this.#fail(new Error("rtc: closed"));
    dc.onerror = () => this.#fail(new Error("rtc: error"));
    pc.onconnectionstatechange = () => {
      if (pc.connectionState === "failed" || pc.connectionState === "closed")
        this.#fail(new Error("rtc: connection lost"));
    };
  }

  set onError(fn: (err: Error) => void) {
    this.#onError = fn;
    if (this.#err) fn(this.#err);
  }

  async read(): Promise<Bytes> {
    for (;;) {
      const b = this.tryRead();
      if (b) return b;
      await new Promise<void>((r) => (this.#waiter = r));
    }
  }

  tryRead(): Bytes | undefined {
    if (this.#err) throw this.#err;
    const b = this.#inbox.shift();
    if (b) this.#buffered -= b.length;
    return b;
  }

  send(b: Bytes): void {
    if (this.#err) throw this.#err;
    this.dc.send(b);
  }

  get pending(): number {
    return this.dc.bufferedAmount;
  }

  close(): void {
    this.#fail(new Error("rtc: closed locally"));
  }

  #fail(err: Error): void {
    if (this.#err) return;
    this.#err = err;
    this.#inbox = [];
    this.dc.onmessage = this.dc.onclose = this.dc.onerror = null;
    this.pc.onconnectionstatechange = null;
    this.dc.close();
    this.pc.close();
    this.#wake();
    this.#onError(err);
  }

  #wake(): void {
    const w = this.#waiter;
    this.#waiter = undefined;
    w?.();
  }
}
