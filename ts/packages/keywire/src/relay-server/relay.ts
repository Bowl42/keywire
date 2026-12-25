import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { Conn, type Limits as ConnLimits, defaultLimits, registerService } from "../conn.ts";
import { resolveDomain } from "../domain.ts";
import { equalBytes } from "../guest/equal-bytes.ts";
import { CODE_CANCEL } from "../mux/frame.ts";
import type { Handshake } from "../noise/handshake.ts";
import { admit, displaces, type RelayGuest, type RelayPeer, registers } from "./admission.ts";
import { type Limits, RELAY_IDLE_TIMEOUT_MS, type RelayConfig, relayLimits } from "./config.ts";
import { forwardService } from "./forward.ts";
import { relayHandshake } from "./handshake.ts";
import type { RelayRequest, RelayService } from "./service.ts";
import {
  Registration,
  type RelayCore,
  type RelayPath,
  type SavedRelaySession,
  type SessionState,
} from "./session.ts";
import { relayUrlNetwork } from "./url.ts";

// RelayAdmission answers a dial before the host upgrades it: a refusal to
// send as the HTTP response, or a slot among the pending handshakes, which
// the host serves with the upgraded path or cancels.
export type RelayAdmission =
  | { ok: false; status: number; body: string }
  | {
      ok: true;
      // serve runs the dial until its session ends.
      serve(path: RelayPath): Promise<void>;
      cancel(): void;
    };

// Relay admits roster credentials and forwards encrypted connections within
// a Network, for the sessions of the Networks it holds.
export class Relay implements RelayCore {
  readonly limits: Limits;
  readonly #cfg: RelayConfig;
  readonly #networks: string[];
  readonly #services: ReadonlyMap<number, RelayService>;
  readonly #sessions = new Set<SessionState>();
  readonly #nodes = new Map<string, SessionState>();
  readonly #handshakes = new Set<RelayPath>();
  #pending = 0;
  #closed = false;

  constructor(cfg: RelayConfig) {
    this.limits = relayLimits(cfg);
    this.#cfg = { ...cfg, domain: resolveDomain(cfg.domain) };
    this.#networks = (cfg.networks ?? []).map((n) => bytesToHex(n));
    this.#services = new Map(cfg.services ?? []);
  }

  get closed(): boolean {
    return this.#closed;
  }

  // sessions counts the connected sessions.
  get sessions(): number {
    return this.#sessions.size;
  }

  // admit answers a dial at urlPath; req, the dial's request, is what
  // RelayConfig.clientAddr resolves its client address from.
  admit(urlPath: string, req?: RelayRequest): RelayAdmission {
    if (this.#closed) return { ok: false, status: 503, body: "closed\n" };
    if (this.#pending >= this.limits.pendingHandshakes) {
      this.log("pending handshake limit", "");
      return { ok: false, status: 503, body: "busy\n" };
    }
    const network = relayUrlNetwork(urlPath);
    if (network === "") return { ok: false, status: 400, body: "no network\n" };
    if (this.#networks.length && !this.#networks.includes(network))
      return { ok: false, status: 403, body: "network not served\n" };
    const from = (req && this.#cfg.clientAddr?.(req)) ?? "";
    this.#pending++;
    let held = true;
    const release = () => {
      if (held) this.#pending--;
      held = false;
    };
    return {
      ok: true,
      cancel: release,
      serve: async (path) => {
        if (!held) {
          path.close();
          return;
        }
        held = false;
        const session = await this.#accept(path, network, from, () => this.#pending--);
        if (!session) return;
        await this.#live(session);
        this.#remove(session);
      },
    };
  }

  close(): void {
    this.#closed = true;
    for (const s of this.#sessions) s.conn.close();
    // Handshakes, which have no session yet, end with their paths.
    for (const path of this.#handshakes) path.close();
  }

  node(network: string, node: string): SessionState | undefined {
    return this.#nodes.get(`${network}/${node}`);
  }

  log(event: string, network: string): void {
    this.#cfg.log?.(`relay ${event}`, network.slice(0, 8).padEnd(8, "0"));
  }

  async #accept(
    path: RelayPath,
    network: string,
    from: string,
    release: () => void,
  ): Promise<SessionState | undefined> {
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      path.close();
    }, this.limits.handshakeTimeoutMs);
    this.#handshakes.add(path);
    try {
      if (this.#closed) throw new Error("keywire: relay closed");
      const id = hexToBytes(network);
      const { hs, hello, binding } = await relayHandshake(
        path,
        id,
        this.#cfg.keypair,
        !!this.#cfg.hibernation,
      );
      const now = Date.now();
      const peer = admit(
        hello,
        id,
        hs.remoteStatic!,
        binding,
        now,
        this.limits.pairLifetimeMs,
        this.#cfg.domain,
      );
      if (timedOut || this.#closed) throw new Error("keywire: relay handshake ended");
      const session = this.#attach(path, hs, network, peer, from, hello.records);
      if (!session) path.close();
      return session;
    } catch {
      path.close();
      return undefined;
    } finally {
      clearTimeout(timer);
      this.#handshakes.delete(path);
      release();
    }
  }

  #attach(
    path: RelayPath,
    hs: Handshake,
    network: string,
    peer: RelayPeer,
    from: string,
    records: Uint8Array[],
  ): SessionState | undefined {
    const l = this.limits;
    let count = 0;
    let total = 0;
    let guestCount = 0;
    let guestTotal = 0;
    let granteeCount = 0;
    for (const s of this.#sessions) {
      const g = s.peer.guest;
      if (g?.pairing) continue;
      if (g) {
        guestTotal++;
        if (peer.guest && s.network === network) {
          guestCount++;
          if (relayGrantee(g) === relayGrantee(peer.guest)) granteeCount++;
        }
      } else {
        total++;
        if (s.network === network) count++;
      }
    }
    const old = registers(peer) ? this.node(network, peer.node) : undefined;
    if (old && !displaces(peer, old.peer)) {
      this.log("node registered by another key", network);
      return undefined;
    }
    const replacement = old ? 1 : 0;
    let limited = total - replacement >= l.sessions || count - replacement >= l.sessionsPerNetwork;
    if (peer.guest)
      limited =
        guestTotal >= l.guestSessions ||
        guestCount >= l.guestSessionsPerNetwork ||
        granteeCount >= l.guestSessionsPerGrantee;
    const now = Date.now();
    if (peer.guest?.pairing) limited = !this.#admitPairer(network, peer.guest, now);
    if (this.#closed || limited) {
      this.log("session limit", network);
      return undefined;
    }
    if (old) this.#sessions.delete(old);
    const passive = !!this.#cfg.hibernation;
    const conn = new Conn(
      path,
      hs,
      peer.key,
      connLimits(peer, passive, this.limits.keptIdleTimeoutMs),
      false,
      // A relay is no application peer: what devices say to each other goes
      // inside the connections it forwards.
      true,
    );
    const session: SessionState = {
      conn,
      path,
      network,
      peer,
      since: now,
      forwards: 0,
      incoming: 0,
      pairs: 0,
      pairsSince: 0,
    };
    // The Relay's services are for owners: a service Node only registers.
    if (registers(peer) && peer.role === "owner" && this.#services.size && peer.claim)
      session.registration = new Registration(
        {
          network: hexToBytes(network),
          node: hexToBytes(peer.node),
          key: peer.key,
          name: peer.name,
          from,
          since: now,
        },
        records,
      );
    this.#install(session);
    this.#registered(session);
    if (old) this.#replace(old.conn, old.path);
    this.log("connected", network);
    return session;
  }

  // replace closes a session that a newer registration of its Node took
  // over, telling a Node that is still running why, so that two processes
  // sharing one key do not keep displacing each other.
  #replace(conn: Conn, path: RelayPath): void {
    this.#forget(path);
    path.closeReplaced?.();
    conn.close();
  }

  // forget has the host drop what it saved of the session over path, whose
  // socket may outlast it: another Relay must not restore an ended session.
  // It comes before the path closes, after which a host can save no more.
  #forget(path: RelayPath): void {
    this.#cfg.hibernation?.save(path, undefined);
  }

  // install serves session's services and, for a Node, lists it as the
  // Node's; under hibernation, the session is saved each time it settles.
  #install(s: SessionState): void {
    registerService(s.conn, 2, forwardService(this, s));
    const r = s.registration;
    if (r)
      for (const [service, svc] of this.#services)
        registerService(s.conn, service, (st) => {
          if (this.#closed) st.reset(CODE_CANCEL);
          else svc.serve(r, st);
        });
    this.#sessions.add(s);
    if (registers(s.peer)) this.#nodes.set(`${s.network}/${s.peer.node}`, s);
    const h = this.#cfg.hibernation;
    // An ended session may still settle, and is not to be saved again.
    if (h) s.conn.onSettle = () => this.#sessions.has(s) && h.save(s.path, saved(s));
  }

  // restore goes on, under hibernation, with a session another Relay saved
  // over path. It tells whether the session is back; if not, path is closed.
  async restore(path: RelayPath, s: SavedRelaySession): Promise<boolean> {
    const own = this.#networks.length === 0 || this.#networks.includes(s.network);
    let conn: Conn | undefined;
    if (this.#cfg.hibernation && !this.#closed && own && Date.now() < this.#deadline(s))
      conn = await Conn.restore(
        path,
        s.conn,
        s.peer.key,
        connLimits(s.peer, true, this.limits.keptIdleTimeoutMs),
        false,
        true,
      ).catch(() => undefined);
    // A registration the Relay does not go on with has ended for its
    // services, which may hold what it gave them beyond this Relay.
    const registration =
      this.#services.size && s.registration && s.peer.role === "owner" && s.peer.node !== ""
        ? new Registration(
            {
              id: s.registration.id,
              network: hexToBytes(s.network),
              node: hexToBytes(s.peer.node),
              key: s.peer.key,
              name: s.peer.name,
              from: s.registration.from,
              since: s.since,
            },
            s.registration.credentials,
          )
        : undefined;
    // Sessions are restored side by side, so the registration is settled
    // only here, with nothing awaited until it is taken.
    const old = registers(s.peer) ? this.node(s.network, s.peer.node) : undefined;
    const replaced = !!old && !outlives(s, old);
    if (!conn || this.#closed || replaced) {
      if (conn && replaced) this.#replace(conn, path);
      else {
        this.#forget(path);
        path.close();
      }
      if (registration) for (const svc of this.#services.values()) svc.ended(registration);
      return false;
    }
    const session: SessionState = {
      conn,
      path,
      network: s.network,
      peer: s.peer,
      since: s.since,
      forwards: 0,
      incoming: 0,
      pairs: s.pairs,
      pairsSince: s.pairsSince,
    };
    if (registration) session.registration = registration;
    if (old) this.#sessions.delete(old);
    this.#install(session);
    this.#registered(session);
    if (old) this.#replace(old.conn, old.path);
    void this.#live(session).then(() => this.#remove(session));
    return true;
  }

  // sweep, under hibernation, ends the sessions silent past their timeout
  // (the longer one while they forward a connection) or past their
  // lifetime.
  sweep(now = Date.now()): void {
    for (const s of this.#sessions)
      if (s.conn.silence() > s.conn.idleBound() || now >= this.#deadline(s)) {
        this.#remove(s);
      }
  }

  // deadline is when s ends at the latest: at its lifetime, or its guest's
  // or service's expiry.
  #deadline(s: Pick<SessionState, "since" | "peer">): number {
    const end = s.since + this.limits.maxLifetimeMs;
    const expires = s.peer.guest?.expiresMs ?? s.peer.claim?.expiresMs ?? 0;
    return expires !== 0 ? Math.min(end, expires) : end;
  }

  // admitPairer tells whether the Relay takes one more device to pair with
  // the Node g names, which must be registered.
  #admitPairer(network: string, g: RelayGuest, now: number) {
    const target = this.node(network, g.node);
    if (!target) return false;
    let total = 0;
    let perNode = 0;
    for (const s of this.#sessions) {
      const sg = s.peer.guest;
      if (!sg?.pairing) continue;
      total++;
      if (s.network === network && sg.node === g.node) perNode++;
    }
    const l = this.limits;
    if (total >= l.pairSessions || perNode >= l.pairSessionsPerNode) return false;
    if (now - target.pairsSince >= 60_000) {
      target.pairsSince = now;
      target.pairs = 0;
    }
    if (target.pairs >= l.pairsPerNodeMinute) return false;
    target.pairs++;
    return true;
  }

  // live waits until the session ends, at the latest at its deadline,
  // which under hibernation sweep() keeps.
  async #live(s: SessionState): Promise<void> {
    if (this.#cfg.hibernation) {
      await s.conn.closed;
      return;
    }
    const cancel = at(this.#deadline(s), () => s.conn.close());
    await s.conn.closed;
    cancel();
  }

  #remove(s: SessionState): void {
    this.#forget(s.path);
    s.conn.close();
    if (this.#sessions.delete(s) && s.peer.node !== "" && this.node(s.network, s.peer.node) === s)
      this.#nodes.delete(`${s.network}/${s.peer.node}`);
    // A replaced session left the set already; its services hear its end
    // all the same, once.
    const r = s.registration;
    if (r && !s.ended) {
      s.ended = true;
      for (const svc of this.#services.values()) svc.ended(r);
    }
  }

  #registered(s: SessionState): void {
    const r = s.registration;
    if (r) for (const svc of this.#services.values()) svc.registered(r);
  }
}

// relayGrantee is who a guest's sessions count against: its Network, or
// every anonymous guest together, as Go's relayGrantee.
function relayGrantee(g: RelayGuest): string {
  return g.grantee.startsWith("key:") ? "anonymous" : g.grantee;
}

// outlives tells whether s, being restored, holds its Node's registration
// against old, which is restored already or registered since: they are as
// displaces has them, and of one key's sessions the later is the one left.
function outlives(s: SavedRelaySession, old: SessionState): boolean {
  if (s.peer.role === old.peer.role && equalBytes(s.peer.key, old.peer.key))
    return s.since > old.since;
  return displaces(s.peer, old.peer);
}

// connLimits are a relay session's, as Go's defaults; a Node is pinged more
// often, as a Node pings Nodes. A passive session pings no one: its peer
// pings, and sweep() watches its silence.
function connLimits(peer: RelayPeer, passive: boolean, keptIdleTimeoutMs: number): ConnLimits {
  return {
    ...defaultLimits,
    maxStreams: 256,
    acceptBacklog: 32,
    keepAliveMs: passive ? 0 : peer.role === "owner" || peer.role === "service" ? 2_000 : 15_000,
    idleTimeoutMs: RELAY_IDLE_TIMEOUT_MS,
    keptIdleTimeoutMs,
    stallTimeoutMs: 30_000,
  };
}

// saved is s as its host keeps it, while it is idle.
function saved(s: SessionState): SavedRelaySession | undefined {
  const conn = s.conn.save();
  if (!conn) return undefined;
  return {
    conn,
    network: s.network,
    peer: s.peer,
    since: s.since,
    pairs: s.pairs,
    pairsSince: s.pairsSince,
    ...(s.registration ? { registration: s.registration.saved() } : {}),
  };
}

// at runs f at the time deadline (ms), beyond what one timer may wait.
function at(deadline: number, f: () => void): () => void {
  let timer: ReturnType<typeof setTimeout>;
  const arm = () => {
    const wait = deadline - Date.now();
    timer = setTimeout(wait > MAX_TIMER ? arm : f, Math.min(Math.max(wait, 0), MAX_TIMER));
  };
  arm();
  return () => clearTimeout(timer);
}

const MAX_TIMER = 2 ** 31 - 1;
