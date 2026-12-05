import { type Conn, type DialOptions, dial } from "../conn.ts";
import { KeywireError } from "../errors.ts";
import { type dialMember, dialVia, dialViaRelay } from "../forward.ts";
import type { Bytes } from "../noise/crypto.ts";
import { dialRelay } from "../relay.ts";
import { maxOwners } from "../roster/limits.ts";
import type { dialRtc } from "../rtc.ts";
import { type NodeConnection, type NodePath, usableEndpoints } from "./path.ts";

export interface Dialers {
  direct: typeof dial;
  // forwarded asks a Node for the target by its key.
  forwarded: typeof dialVia;
  // member asks every Node given at once for a member, by its key, and
  // dials through the first to answer OK.
  member?: typeof dialMember;
  // relayed asks a relay session for the target Node by its id.
  relayed?: typeof dialViaRelay;
  // A supplied relay dialer owns shared sessions beyond an individual race.
  relay?: typeof dialRelay;
  releaseRelay?: (url: string, conn: Conn) => void;
  rtc?: typeof dialRtc;
}

// Direct paths get a head start while one may still answer, and win
// immediately. The first indirect
// path waits briefly for its rivals so the faster one is kept; later rounds
// improve it further, so the wait stays short.
const INDIRECT_GRACE_MS = 500;

export function raceNode(
  endpoints: string[],
  via: () => Conn[],
  options: DialOptions & { node?: Bytes; relays?: string[] },
  signal: AbortSignal,
  dialers: Dialers = { direct: dial, forwarded: dialVia },
): Promise<NodeConnection> {
  return new Promise((resolve, reject) => {
    const attempts = new Set<AbortController>();
    let done = false;
    let forwarding = false;
    let pending = 0;
    let relayActive = 0;
    const relayQueue: (() => void)[] = [];
    const nextRelay = () => {
      if (!done && relayActive < 4) relayQueue.shift()?.();
    };
    let directs = 0;
    let best: NodeConnection | undefined;
    let selection: ReturnType<typeof setTimeout> | undefined;
    const cleanup = () => {
      clearTimeout(headStart);
      clearTimeout(timeout);
      clearTimeout(selection);
      signal.removeEventListener("abort", abort);
      for (const attempt of attempts) attempt.abort();
      attempts.clear();
    };
    // last is why the last path failed, which an unreachable Node wraps.
    let last: unknown;
    const finish = (
      winner?: NodeConnection,
      error: unknown = new KeywireError("unreachable", "Node", last),
    ) => {
      if (done) return;
      done = true;
      cleanup();
      if (best && best !== winner) best.conn.close();
      if (winner) resolve(winner);
      else reject(error);
    };
    const abort = () => finish(undefined, new Error("Node connection cancelled"));
    const settled = () => {
      if (forwarding && pending === 0 && relayQueue.length === 0) finish(best);
    };
    const start = (
      path: NodePath,
      run: (signal: AbortSignal) => Promise<Conn>,
      via: { relay?: string; carrier?: Conn } = {},
    ) => {
      const attempt = new AbortController();
      attempts.add(attempt);
      pending++;
      void Promise.resolve()
        .then(async () => {
          attempt.signal.throwIfAborted();
          const conn = await run(attempt.signal);
          if (done) {
            conn.close();
            throw new Error("Node connection cancelled");
          }
          const cancel = () => conn.close();
          attempt.signal.addEventListener("abort", cancel, { once: true });
          try {
            if (path !== "direct") await conn.probe(3000);
            return conn;
          } catch (error) {
            conn.close();
            throw error;
          } finally {
            attempt.signal.removeEventListener("abort", cancel);
          }
        })
        .then(
          (conn) => {
            attempts.delete(attempt);
            pending--;
            if (path === "relayed") {
              relayActive--;
              nextRelay();
            }
            if (done) return conn.close();
            const result = { conn, path, ...via };
            if (path === "direct") return finish(result);
            if (!best || conn.rtt() < best.conn.rtt()) {
              best?.conn.close();
              best = result;
              void conn.closed.then(() => {
                if (done || best !== result) return;
                best = undefined;
                settled();
              });
            } else conn.close();
            selection ??= setTimeout(() => finish(best), INDIRECT_GRACE_MS);
            settled();
          },
          (error: unknown) => {
            attempts.delete(attempt);
            pending--;
            if (path === "relayed") {
              relayActive--;
              nextRelay();
            }
            last = error;
            if (path === "direct" && --directs === 0) indirect();
            settled();
          },
        );
    };
    // Indirect paths, once the direct ones had their head start or all
    // failed: no reason to wait for those that cannot answer.
    const indirect = () => {
      if (forwarding || done) return;
      clearTimeout(headStart);
      forwarding = true;
      const node = options.node;
      // Nodes forward by key, to as many as the roster has.
      for (const conn of via().slice(0, maxOwners)) {
        start("forwarded", (signal) => dialers.forwarded(conn, { ...options, signal }), {
          carrier: conn,
        });
      }
      for (const url of node ? usableEndpoints(options.relays ?? []).slice(0, 256) : []) {
        relayQueue.push(() => {
          relayActive++;
          start(
            "relayed",
            async (signal) => {
              const conn = await (dialers.relay ?? dialRelay)(url, { ...options, signal });
              try {
                signal.throwIfAborted();
                const target = await (dialers.relayed ?? dialViaRelay)(conn, node!, {
                  ...options,
                  signal,
                });
                void target.closed.then(() => {
                  if (dialers.releaseRelay) dialers.releaseRelay(url, conn);
                  else if (!dialers.relay) conn.close();
                });
                return target;
              } catch (error) {
                if (dialers.releaseRelay) dialers.releaseRelay(url, conn);
                else if (!dialers.relay) conn.close();
                throw error;
              }
            },
            { relay: url },
          );
        });
      }
      for (let i = 0; i < 4; i++) nextRelay();
      settled();
    };
    const headStart = setTimeout(indirect, 1500);
    // Also bound injected or stalled dialers, independently of transport limits.
    const timeout = setTimeout(
      () => finish(best, new KeywireError("unreachable", "Node connection timed out", last)),
      20_000,
    );
    signal.addEventListener("abort", abort, { once: true });
    if (signal.aborted) return abort();
    for (const endpoint of usableEndpoints(endpoints)) {
      directs++;
      start("direct", (signal) => dialers.direct(endpoint, { ...options, signal }));
    }
    if (directs === 0) indirect();
  });
}
