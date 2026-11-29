import type { Conn } from "../conn.ts";
import { dialRelay, type RelayOptions } from "../relay.ts";

interface Session {
  abort: AbortController;
  promise: Promise<Conn>;
  conn?: Conn;
  waiters: number;
}

// One open or opening session per URL. Attempts cancel their own wait;
// only the last waiter can cancel a handshake shared by several Nodes.
export class RelaySessions {
  readonly #sessions = new Map<string, Session>();

  constructor(private readonly dialer: typeof dialRelay = dialRelay) {}

  get = (url: string, options: RelayOptions): Promise<Conn> => {
    options.signal?.throwIfAborted();
    let session = this.#sessions.get(url);
    if (!session) {
      if (this.#sessions.size >= 256) return Promise.reject(new Error("Too many relay sessions"));
      const abort = new AbortController();
      const current: Session = {
        abort,
        waiters: 0,
        promise: Promise.resolve()
          .then(() => {
            abort.signal.throwIfAborted();
            return this.dialer(url, { ...options, signal: abort.signal });
          })
          .then(
            (conn) => {
              if (abort.signal.aborted) {
                conn.close();
                throw new Error("Relay connection cancelled");
              }
              current.conn = conn;
              void conn.closed.then(() => {
                if (this.#sessions.get(url) === current) this.#sessions.delete(url);
              });
              return conn;
            },
            (error) => {
              if (this.#sessions.get(url) === current) this.#sessions.delete(url);
              throw error;
            },
          ),
      };
      session = current;
      this.#sessions.set(url, current);
    }
    const current = session;
    current.waiters++;
    return new Promise((resolve, reject) => {
      let done = false;
      const finish = () => {
        if (done) return false;
        done = true;
        options.signal?.removeEventListener("abort", cancel);
        current.waiters--;
        return true;
      };
      const cancel = () => {
        if (!finish()) return;
        if (current.waiters === 0 && !current.conn) {
          current.abort.abort();
          if (this.#sessions.get(url) === current) this.#sessions.delete(url);
        }
        reject(new Error("Relay connection cancelled"));
      };
      options.signal?.addEventListener("abort", cancel, { once: true });
      void current.promise.then(
        (conn) => {
          if (finish()) resolve(conn);
        },
        (error) => {
          if (finish()) reject(error);
        },
      );
    });
  };

  retain(urls: Set<string>): void {
    for (const [url, session] of this.#sessions) {
      if (urls.has(url)) continue;
      this.#sessions.delete(url);
      session.abort.abort();
      session.conn?.close();
    }
  }

  probe(timeoutMs: number): Promise<void> {
    return Promise.allSettled(
      [...this.#sessions.values()].flatMap(({ conn }) => (conn ? [conn.probe(timeoutMs)] : [])),
    ).then(() => {});
  }

  close(): void {
    this.retain(new Set());
  }
}
