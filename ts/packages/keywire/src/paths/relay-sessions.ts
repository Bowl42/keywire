import type { Conn } from "../conn.ts";
import { dialRelay, type RelayOptions } from "../relay.ts";

interface Session {
  abort: AbortController;
  promise: Promise<Conn>;
  conn?: Conn;
  waiters: number;
  users: number;
}

// One open or opening session per URL. Attempts cancel their own wait;
// only the last waiter can cancel a handshake shared by several Nodes.
export class RelaySessions {
  readonly #sessions = new Map<string, Session>();
  readonly #history = new Map<
    string,
    { next: number; delay: number; error?: unknown; rtt: number }
  >();

  constructor(private readonly dialer: typeof dialRelay = dialRelay) {}

  get = (url: string, options: RelayOptions): Promise<Conn> => {
    options.signal?.throwIfAborted();
    const previous = this.#history.get(url);
    if (previous && previous.next > Date.now()) return Promise.reject(previous.error);
    let session = this.#sessions.get(url);
    if (!session) {
      if (this.#sessions.size >= 256) return Promise.reject(new Error("Too many relay sessions"));
      const abort = new AbortController();
      const current: Session = {
        abort,
        waiters: 0,
        users: 0,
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
              this.#remember(url, { next: 0, delay: 0, rtt: conn.rtt() });
              void conn.closed.then(() => {
                this.#remember(url, { next: 0, delay: 0, rtt: conn.rtt() });
                if (this.#sessions.get(url) === current) this.#sessions.delete(url);
              });
              return conn;
            },
            (error) => {
              if (!abort.signal.aborted) {
                const delay = Math.min(60_000, Math.max(1000, (previous?.delay ?? 0) * 2));
                this.#remember(url, {
                  next: Date.now() + delay,
                  delay,
                  error,
                  rtt: previous?.rtt ?? 0,
                });
              }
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
          if (finish()) {
            current.users++;
            resolve(conn);
          }
        },
        (error) => {
          if (finish()) reject(error);
        },
      );
    });
  };

  release = (url: string, conn: Conn): void => {
    const session = this.#sessions.get(url);
    if (!session || session.conn !== conn) return;
    session.users--;
    if (session.users === 0 && session.waiters === 0) {
      this.#sessions.delete(url);
      session.abort.abort();
      session.conn?.close();
    }
  };

  networkChanged(): void {
    const retryAt = Date.now() + 1000;
    for (const history of this.#history.values()) history.next = Math.min(history.next, retryAt);
  }

  #remember(
    url: string,
    history: { next: number; delay: number; error?: unknown; rtt: number },
  ): void {
    if (!this.#history.has(url) && this.#history.size >= 256)
      this.#history.delete(this.#history.keys().next().value!);
    this.#history.set(url, history);
  }

  order(urls: string[]): string[] {
    const rank = (url: string) => {
      const conn = this.#sessions.get(url)?.conn;
      if (conn) return conn.rtt() || 1;
      return this.#history.get(url)?.rtt || Infinity;
    };
    return urls.slice().sort((a, b) => rank(a) - rank(b));
  }

  retain(urls: Set<string>): void {
    for (const [url, session] of this.#sessions) {
      if (urls.has(url)) continue;
      this.#sessions.delete(url);
      session.abort.abort();
      session.conn?.close();
    }
  }

  probe(timeoutMs: number): Promise<void> {
    const pending = [...this.#sessions.values()].flatMap(({ conn }) => (conn ? [conn] : []));
    return Promise.all(pending.map((conn) => conn.probe(timeoutMs).catch(() => {}))).then(() => {});
  }

  close(): void {
    this.#history.clear();
    this.retain(new Set());
  }
}
