import { bytesToHex } from "@noble/hashes/utils.js";
import { openServiceStream, registerService } from "../conn.ts";
import { RelayHelloSchema } from "../gen/keywire/v1/relay_pb.ts";
import { equalBytes } from "../guest/equal-bytes.ts";
import { CODE_CANCEL } from "../mux/frame.ts";
import type { Stream } from "../mux/stream.ts";
import { decode } from "../strict-proto.ts";
import { admit } from "./admission.ts";
import type { RelayConfig } from "./config.ts";
import { readAtLeast } from "./service-read.ts";
import type { RelayCore, RelayPath, SessionState } from "./session.ts";
import { acceptLink, type Link, requireTransit, validTicket } from "./transit-link.ts";
import type { TerminalPins } from "./transit-policy.ts";

const ok = Uint8Array.of(1);
interface Slot {
  guest: boolean;
  node: string;
  key: string;
}
export class Terminal {
  readonly #pins: TerminalPins;
  readonly #cfg: RelayConfig;
  readonly #core: RelayCore;
  readonly #sessions: Set<SessionState>;
  readonly #recent = new Map<string, number>();
  readonly #active = new Map<string, Slot>();
  readonly #paths = new Set<RelayPath>();
  constructor(pins: TerminalPins, cfg: RelayConfig, core: RelayCore, sessions: Set<SessionState>) {
    requireTransit(equalBytes(pins.key, cfg.keypair.publicKey));
    this.#cfg = cfg;
    this.#pins = pins;
    this.#core = core;
    this.#sessions = sessions;
  }
  enabled(network: string) {
    return !this.#core.closed && network === this.#pins.scope && Date.now() < this.#pins.expires;
  }
  close() {
    for (const p of this.#paths) p.close();
  }
  counts() {
    let guest = 0;
    for (const s of this.#active.values()) if (s.guest) guest++;
    return { scope: this.#pins.scope, guest, owner: this.#active.size - guest };
  }
  install(s: SessionState) {
    if (!this.enabled(s.network) || !s.peer.claim) return;
    let busy = false;
    registerService(s.conn, 10, (st) => {
      if (busy || !this.enabled(s.network)) {
        st.reset(CODE_CANCEL);
        return;
      }
      busy = true;
      const timer = setTimeout(() => st.reset(CODE_CANCEL), 5000);
      const register = async () => {
        requireTransit(equalBytes(await readAtLeast(st, 32), this.#pins.id));
        await st.write(ok);
        requireTransit(equalBytes(await readAtLeast(st, 1), ok) && this.enabled(s.network));
        s.corridor = bytesToHex(this.#pins.id);
        await st.write(ok);
        await st.closeWrite();
      };
      void register()
        .catch(() => st.reset(CODE_CANCEL))
        .finally(() => {
          clearTimeout(timer);
          busy = false;
        });
    });
  }
  #capacity(slot: Slot, target: SessionState) {
    const l = this.#core.limits;
    let total = 0,
      network = 0,
      anon = 0,
      principal = 0,
      dest = 0,
      transits = 0;
    for (const s of this.#sessions) {
      const g = s.peer.guest;
      if (g?.pairing || Boolean(g) !== slot.guest) continue;
      total++;
      if (s.network === this.#pins.scope) {
        network++;
        if (g?.grantee.startsWith("key:")) anon++;
      }
    }
    for (const s of this.#active.values()) {
      if (s.node === slot.node) dest++;
      if (s.guest !== slot.guest) continue;
      if (s.key === slot.key) principal++;
      transits++;
      total++;
      network++;
      if (s.guest) anon++;
    }
    if (
      this.#recent.size >= 4096 ||
      principal >= 2 ||
      dest >= 8 ||
      target.incoming >= l.forwardsPerNode
    )
      return false;
    return slot.guest
      ? transits < 2 &&
          anon < l.guestSessionsPerGrantee - 2 &&
          network < l.guestSessionsPerNetwork - 4 &&
          total < l.guestSessions
      : transits < 16 && total < l.sessions - 2 && network < l.sessionsPerNetwork - 2;
  }
  async serve(path: RelayPath, release: () => void) {
    const p = this.#pins;
    let outer: Link | undefined, inner: Link | undefined, stream: Stream | undefined;
    let free: (() => void) | undefined;
    let closed = false;
    // The status a failure on the nested link is answered with, until the
    // circuit is ready: refused while the hello and ticket are checked,
    // unreachable while the target is asked to deliver.
    let status: 0 | 3 | undefined;
    const stop = () => {
      if (closed) return;
      closed = true;
      outer?.close();
      inner?.close();
      stream?.reset(CODE_CANCEL);
      path.close();
    };
    this.#paths.add(path);
    const setup = setTimeout(stop, 10000);
    let life: ReturnType<typeof setTimeout> | undefined;
    let idle: ReturnType<typeof setTimeout> | undefined;
    try {
      path.onError = stop;
      const a = await acceptLink(
        { read: () => path.read(), send: async (b) => path.send(b) },
        p.binding,
        this.#cfg.keypair,
        stop,
        p.first,
      );
      outer = a.link;
      requireTransit(!closed && equalBytes(await outer.exact(1), ok));
      await outer.write(ok);
      const b = await acceptLink(
        outer.nested(),
        p.binding,
        this.#cfg.keypair,
        stop,
        undefined,
        a.t,
      );
      inner = b.link;
      status = 0;
      const t = b.t;
      const hello = decode(RelayHelloSchema, await inner.message());
      const now = Date.now();
      const peer = admit(
        hello,
        p.network,
        t.slice(40, 72),
        b.hs.binding,
        now,
        this.#core.limits.pairLifetimeMs,
        this.#cfg.domain,
      );
      const node = bytesToHex(t.slice(0, 16));
      const nonce = bytesToHex(t.slice(16, 32));
      const slot = { guest: t[72] === 1, node, key: bytesToHex(peer.key) };
      requireTransit(!closed && this.enabled(p.scope) && validTicket(t));
      requireTransit(
        slot.guest
          ? hello.guest?.share &&
              peer.guest?.grantee.startsWith("key:") &&
              peer.guest.node === node &&
              !peer.guest.pairing
          : peer.claim && peer.node !== node,
      );
      for (const [k, end] of this.#recent) if (now >= end) this.#recent.delete(k);
      requireTransit(!this.#recent.has(nonce) && !this.#active.has(nonce));
      const target = this.#core.node(p.scope, node);
      if (!target || target.corridor !== bytesToHex(p.id)) {
        await inner.refuse(3);
        return;
      }
      if (!this.#capacity(slot, target)) {
        await inner.refuse(2);
        return;
      }
      this.#recent.set(nonce, now + 30000);
      this.#active.set(nonce, slot);
      target.incoming++;
      free = () => {
        target.incoming--;
        this.#active.delete(nonce);
      };
      if (this.#cfg.rememberTransit) {
        // A ticket spent before a sleep is a replay, refused like one seen now.
        requireTransit(await this.#cfg.rememberTransit(nonce));
        status = 3;
        requireTransit(
          !closed &&
            this.enabled(p.scope) &&
            this.#core.node(p.scope, node) === target &&
            validTicket(t),
        );
      }
      status = 3;
      stream = openServiceStream(target.conn, 11);
      stream.keep();
      const head = await readAtLeast(stream, 1);
      requireTransit(
        head[0] === 1 &&
          !closed &&
          this.enabled(p.scope) &&
          this.#core.node(p.scope, node) === target &&
          validTicket(t),
      );
      status = undefined;
      await inner.write(ok);
      clearTimeout(setup);
      release();
      const expires = peer.guest?.expiresMs;
      const span = Math.min(
        3600000,
        this.#core.limits.maxLifetimeMs,
        expires ? expires - Date.now() : Infinity,
      );
      requireTransit(span > 0 && !closed);
      life = setTimeout(stop, span);
      const progress = () => {
        clearTimeout(idle);
        idle = setTimeout(stop, Math.min(90000, this.#core.limits.keptIdleTimeoutMs));
      };
      progress();
      const pumps = [
        copy(inner, stream, stop, progress),
        copy(stream, inner, stop, progress, head.subarray(1)),
      ].map((p) => p.catch(stop));
      await Promise.race(pumps);
      stop();
      await Promise.all(pumps);
    } catch {
      this.#core.log("transit ended", p.scope);
      // Not for a link already closed: it has nowhere to send a status.
      if (inner && status !== undefined && !closed) await inner.refuse(status).catch(() => {});
    } finally {
      stop();
      free?.();
      release();
      this.#paths.delete(path);
      clearTimeout(setup);
      clearTimeout(life);
      clearTimeout(idle);
    }
  }
}

async function copy(
  src: Link | Stream,
  dst: Link | Stream,
  stop: () => void,
  progress: () => void,
  first?: Uint8Array<ArrayBuffer>,
) {
  let total = 0;
  for (;;) {
    const data = first?.length ? first : await src.read();
    first = undefined;
    if (!data) return;
    total += data.length;
    requireTransit(total <= 1 << 30);
    const timer = setTimeout(stop, 30000);
    try {
      await dst.write(data);
    } finally {
      clearTimeout(timer);
    }
    progress();
  }
}
