import { dial } from "../conn.ts";
import { dialMember, dialVia, dialViaRelay } from "../forward.ts";
import { dialRtc } from "../rtc.ts";
import { type LinkHooks, NodeLink } from "./link.ts";
import type { Dialers } from "./race.ts";
import { RelaySessions } from "./relay-sessions.ts";

// NodePaths keeps the paths to the Nodes of a network, sharing one session
// with each Relay among them.
export class NodePaths {
  readonly #relays: RelaySessions;
  readonly #dialers: Required<Dialers>;
  readonly #stun: readonly string[];

  // stun are the host:port addresses of STUN servers asked, besides each
  // Relay's, where this device's packets come from beyond its NAT.
  constructor(dialers: Partial<Dialers> = {}, stun: readonly string[] = []) {
    this.#stun = stun;
    this.#relays = new RelaySessions(dialers.relay);
    this.#dialers = {
      direct: dialers.direct ?? dial,
      forwarded: dialers.forwarded ?? dialVia,
      member: dialers.member ?? dialMember,
      relayed: dialers.relayed ?? dialViaRelay,
      relay: this.#relays.get,
      rtc: dialers.rtc ?? dialRtc,
    };
  }

  link(hooks: LinkHooks): NodeLink {
    return new NodeLink(this.#dialers, this.#stun, {
      ...hooks,
      target: () => {
        const target = hooks.target();
        return { ...target, relays: this.#relays.order(target.relays) };
      },
    });
  }

  // retainRelays closes the sessions with Relays no Node lists any more.
  retainRelays(urls: Set<string>): void {
    this.#relays.retain(urls);
  }

  // probeRelays checks each Relay session is still alive.
  probeRelays(timeoutMs: number): Promise<void> {
    return this.#relays.probe(timeoutMs);
  }

  close(): void {
    this.#relays.close();
  }
}
