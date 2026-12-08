import type { Conn, DialOptions } from "../conn.ts";
import type { Bytes } from "../noise/crypto.ts";
import { improvesPath, isDirect, type NodeConnection, usableEndpoints } from "./path.ts";
import { type Dialers, raceNode } from "./race.ts";
import { probePaths } from "./upgrades.ts";

// Each failed peer-to-peer offer doubles the wait before the next, up to a
// bound; a network change ends it.
const RTC_RETRY_MS = 10_000;
const RTC_RETRY_MAX_MS = 120_000;

// NodeTarget is where a device may be reached: a Node at its endpoints,
// through Nodes and through its relays; a member only through Nodes.
export interface NodeTarget {
  endpoints: string[];
  relays: string[];
  // node is a Node's id in the roster, which relays need.
  node?: Bytes;
  // offer says this device offers the peer-to-peer path over an indirect
  // connection, rather than waiting for the target's offer: a device that
  // is no Node offers to a Node, and of two Nodes or two other devices the
  // lower key offers. True by default.
  offer?: boolean;
  // stunRelays are the relays whose STUN servers an offer asks: relays by
  // default.
  stunRelays?: string[];
}

export interface LinkHooks {
  target: () => NodeTarget;
  dialOptions: () => DialOptions;
  // via are the connections to Nodes this one may be forwarded through.
  via: () => Conn[];
  // live is the connection in use, which a better path replaces.
  live: () => Conn | undefined;
  // better says a better path is ready: the next connect returns it.
  better: () => void;
  // measure offers an indirect path found no better by class, for its
  // round trip to be measured beside the one in use; it says whether it
  // was taken. One not taken is closed.
  measure?: (result: NodeConnection) => boolean;
}

// NodeLink keeps the paths to one Node: it connects over the best path it
// finds, and while that path is indirect keeps looking for a better one.
export class NodeLink {
  // route is the path the last connection took.
  route: NodeConnection | undefined;
  #abort: AbortController | undefined;
  #ready: NodeConnection | undefined;
  #upgrades: ReturnType<typeof probePaths> | undefined;
  #relayRound = 0;
  #rtcAfter = 0;
  #rtcFailures = 0;

  constructor(
    private readonly dialers: Required<Dialers>,
    private readonly stun: readonly string[],
    private readonly hooks: LinkHooks,
  ) {}

  // connect returns a better path found meanwhile, or races the Node's paths.
  async connect(options: DialOptions = this.hooks.dialOptions()): Promise<NodeConnection> {
    this.#abort = new AbortController();
    if (this.#ready) {
      const ready = this.#ready;
      this.#ready = undefined;
      this.route = ready;
      return ready;
    }
    const target = this.hooks.target();
    const result: NodeConnection = target.node
      ? await raceNode(
          target.endpoints,
          this.hooks.via,
          { ...options, node: target.node, relays: target.relays },
          this.#abort.signal,
          this.dialers,
        )
      : // A member has no address: a Node that holds it forwards to it.
        {
          ...(await this.dialers.member(this.hooks.via(), {
            ...options,
            signal: this.#abort.signal,
          })),
          path: "forwarded",
        };
    this.route = result;
    return result;
  }

  // accepted makes result, a connection the target made, the route, as
  // connect does for one this device made.
  accepted(result: NodeConnection): void {
    this.route = result;
  }

  // connected starts looking for a better path than an indirect route.
  connected(): void {
    this.disconnected();
    if (!isDirect(this.route?.path)) this.#upgrades = probePaths((signal) => this.#round(signal));
  }

  disconnected(): void {
    this.#upgrades?.stop();
    this.#upgrades = undefined;
  }

  // networkChanged lets a peer-to-peer path be offered again at once.
  networkChanged(): void {
    this.#rtcAfter = 0;
  }

  // upgrade looks for a better path now, unless already looking.
  upgrade(): void {
    this.#upgrades?.run();
  }

  close(): void {
    this.#abort?.abort();
    this.disconnected();
    this.#ready?.conn.close();
    this.#ready = undefined;
  }

  async #round(signal: AbortSignal): Promise<void> {
    const current = this.route!;
    const target = this.hooks.target();
    const relays = usableEndpoints(target.relays).filter((url) => url !== current.relay);
    const relay = relays.length ? relays[this.#relayRound++ % relays.length] : undefined;
    const result = await raceNode(
      target.endpoints,
      () => [],
      {
        ...this.hooks.dialOptions(),
        ...(target.node && { node: target.node }),
        relays: relay ? [relay] : [],
      },
      signal,
      this.dialers,
    ).catch(() => undefined);
    // A WebSocket to one of its endpoints is the simpler direct path; a
    // peer-to-peer one is offered only where none answers.
    const peer =
      result && isDirect(result.path) ? undefined : await this.#rtc(current, target, signal);
    if (peer) result?.conn.close();
    const best = peer ?? result;
    if (best) this.#improve(current, best, signal);
  }

  // #rtc offers a peer-to-peer path over the Node's live connection.
  async #rtc(
    current: NodeConnection,
    target: NodeTarget,
    signal: AbortSignal,
  ): Promise<NodeConnection | undefined> {
    if (target.offer === false || Date.now() < this.#rtcAfter) return undefined;
    try {
      const conn = await this.dialers.rtc(current.conn, {
        ...this.hooks.dialOptions(),
        relays: usableEndpoints(target.stunRelays ?? target.relays),
        stun: this.stun,
        signal,
      });
      this.#rtcFailures = 0;
      return { conn, path: "peer-to-peer" };
    } catch {
      if (!signal.aborted)
        this.#rtcAfter =
          Date.now() + Math.min(RTC_RETRY_MS * 2 ** this.#rtcFailures++, RTC_RETRY_MAX_MS);
      return undefined;
    }
  }

  #improve(current: NodeConnection, result: NodeConnection, signal: AbortSignal): void {
    if (signal.aborted || this.hooks.live() !== current.conn) {
      result.conn.close();
      return;
    }
    if (!improvesPath(current, result)) {
      if (isDirect(result.path) || !this.hooks.measure?.(result)) result.conn.close();
      return;
    }
    this.#ready = result;
    void result.conn.closed.then(() => {
      if (this.#ready === result) this.#ready = undefined;
    });
    this.hooks.better();
  }
}
