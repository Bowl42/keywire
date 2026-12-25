import { type Conn, FEATURE_NAMED_SERVICES, openServiceStream, registerService } from "../conn.ts";
import { CODE_CANCEL } from "../mux/frame.ts";
import { Signal } from "../mux/signal.ts";
import type { Stream } from "../mux/stream.ts";
import type { Roster } from "../roster/state.ts";
import { exchange } from "./exchange.ts";

// RosterSyncOptions tune syncRoster.
export interface RosterSyncOptions {
  // now is the roster's clock, in ms since the epoch; Date.now by default.
  now?: () => number;
  // timeoutMs bounds each exchange; 10 s by default.
  timeoutMs?: number;
  // initiate syncs at once, as the side that made the connection does;
  // true by default.
  initiate?: boolean;
}

export interface RosterSync {
  sync(): Promise<void>;
  close(): void;
}

// syncRoster starts an exchange and serves service 1 until close or connection shutdown.
// sync coalesces requests, including changes made during an active exchange.
export function syncRoster(
  conn: Conn,
  roster: Roster,
  onChange: (records: Uint8Array[]) => void,
  opts: RosterSyncOptions = {},
): RosterSync {
  const active = new Set<Stream>();
  const available = new Signal();
  let closed = false;
  let outgoing: Promise<void> | undefined;
  let requested = false;

  const run = async (stream: Stream, opener: boolean) => {
    active.add(stream);
    const timer = setTimeout(() => stream.reset(CODE_CANCEL), opts.timeoutMs ?? 10_000);
    try {
      const services = (conn.features & FEATURE_NAMED_SERVICES) !== 0n;
      await exchange(stream, roster, opener, onChange, opts.now ?? Date.now, services);
    } catch (err) {
      stream.reset(CODE_CANCEL);
      throw err;
    } finally {
      clearTimeout(timer);
      active.delete(stream);
      available.notify();
    }
  };

  registerService(conn, 1, (stream) => {
    if (closed || active.size >= 2) {
      stream.reset(CODE_CANCEL);
      return;
    }
    void run(stream, false).catch(() => {});
  });

  const handle: RosterSync = {
    sync() {
      if (closed) return Promise.reject(new Error("keywire: roster sync closed"));
      requested = true;
      outgoing ??= (async () => {
        while (requested && !closed) {
          while (active.size >= 2 && !closed) await available.wait();
          if (closed) throw new Error("keywire: roster sync closed");
          requested = false;
          await run(openServiceStream(conn, 1), true);
        }
      })().finally(() => {
        outgoing = undefined;
      });
      return outgoing;
    },
    close() {
      if (closed) return;
      closed = true;
      for (const stream of active) stream.reset(CODE_CANCEL);
      available.notify();
    },
  };
  void conn.closed.then(() => handle.close());
  if (opts.initiate ?? true) void handle.sync().catch(() => {});
  return handle;
}
