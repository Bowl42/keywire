import { SessionClosed } from "../mux/errors.ts";
import type { Stream } from "../mux/stream.ts";
import { Failure } from "./errors.ts";

// probeMs is how long a link goes without a refusal before its gate lets
// one stream more than it last learned the Node takes: the Node's bound
// is its own, and may be wider than a refusal under a passing burst
// suggested.
export const probeMs = 30_000;

// Hold is a stream the gate let open, or one waiting to.
export interface Hold {
  // release gives the stream's place back; again does nothing.
  release(): void;
  // bind releases the hold as st ends.
  bind(st: Stream): void;
  // refused tells the gate the Node refused the stream as it opened, so
  // it holds more than the Node takes; the hold is released. It says
  // whether the refusal was for that, and the request should wait for a
  // place again rather than fail: false where the gate held nothing else.
  refused(): boolean;
}

interface Waiter {
  long: boolean;
  go: (h: Hold) => void;
  fail: (e: Error) => void;
  yieldTo?: (() => void) | undefined;
  bounded: boolean;
}

interface Held {
  long: boolean;
  // yield, on a long-lived stream, ends it so that it starts again later,
  // giving its place to a request.
  yield?: () => void;
  // at is how many streams were held as it opened, itself included.
  at: number;
  done: boolean;
}

// StreamGate schedules the streams a Remote opens on one link. A Node
// takes a bounded number of streams on each connection and refuses the
// rest at once; the gate learns that bound from the first refusal rather
// than knowing a number, and from then has the rest wait for a place in
// turn, requests (commands, queries, reads) before long-lived streams
// (mirrors, logs, feeds, channels). Where a request waits and long-lived
// streams hold the places, the newest that can start again gives its
// place up and waits behind it, so that a command never waits on a view.
export class StreamGate {
  #ceiling = Number.POSITIVE_INFINITY;
  #lastRefusal = 0;
  readonly #held = new Set<Held>();
  readonly #waiting: Waiter[] = [];
  #closed: Error | undefined;
  #probe: ReturnType<typeof setTimeout> | undefined;
  readonly #now: () => number;

  constructor(now: () => number = () => performance.now()) {
    this.#now = now;
  }

  // ceiling is the most streams the gate lets open at once: unbounded
  // until the Node refuses one.
  get ceiling(): number {
    return this.#ceiling;
  }

  get open(): number {
    return this.#held.size;
  }

  get waiting(): number {
    return this.#waiting.length;
  }

  // admit calls go with a hold once a stream may open, at once where it
  // may now; yield, for a long-lived stream that can start again, lets the
  // gate end it for a request. It returns what stops the wait, or does
  // nothing once go was called. A closed gate calls fail instead. most,
  // where given, bounds how many streams given one may wait at once: past
  // it fail is called with busy, where the stream would wait.
  admit(
    long: boolean,
    go: (h: Hold) => void,
    fail: (e: Error) => void,
    yieldTo?: () => void,
    most?: number,
  ): () => void {
    if (this.#closed) {
      fail(this.#closed);
      return () => {};
    }
    const w: Waiter = { long, go, fail, yieldTo, bounded: most !== undefined };
    if (this.#fits() && this.#waiting.length === 0) {
      this.#grant(w);
      return () => {};
    }
    if (most !== undefined && this.#waiting.filter((x) => x.bounded).length >= most) {
      fail(new Failure("busy", "too many streams are waiting for a place on the link"));
      return () => {};
    }
    // Requests go before long-lived streams; each kind in turn.
    const i = long ? this.#waiting.length : this.#waiting.findIndex((x) => x.long);
    this.#waiting.splice(i < 0 ? this.#waiting.length : i, 0, w);
    this.#makeRoom();
    this.#pump();
    return () => {
      const at = this.#waiting.indexOf(w);
      if (at >= 0) this.#waiting.splice(at, 1);
      if (this.#waiting.length === 0) this.#unprobe();
    };
  }

  // wait resolves with a hold once a request's stream may open. signal
  // aborting takes it out of the queue, and rejects with its reason; most
  // is admit's.
  wait(long: boolean, signal?: AbortSignal, most?: number): Promise<Hold> {
    return new Promise((resolve, reject) => {
      if (signal?.aborted) {
        reject(signal.reason);
        return;
      }
      // settled says admit answered: at once, before the listener is
      // added, or later, after.
      let settled = false;
      const abort = () => {
        stop();
        reject(signal!.reason);
      };
      const stop = this.admit(
        long,
        (h) => {
          settled = true;
          signal?.removeEventListener("abort", abort);
          resolve(h);
        },
        (e) => {
          settled = true;
          signal?.removeEventListener("abort", abort);
          reject(e);
        },
        undefined,
        most,
      );
      if (!settled) signal?.addEventListener("abort", abort, { once: true });
    });
  }

  // close fails every wait, now and later: the link is gone.
  close(why: Error = new SessionClosed("link lost")): void {
    if (this.#closed) return;
    this.#closed = why;
    this.#unprobe();
    for (const w of this.#waiting.splice(0)) w.fail(why);
  }

  #fits(): boolean {
    return this.#held.size < this.#ceiling;
  }

  #grant(w: Waiter): void {
    const h: Held = { long: w.long, at: this.#held.size + 1, done: false };
    if (w.yieldTo) h.yield = w.yieldTo;
    this.#held.add(h);
    const release = () => {
      if (h.done) return;
      h.done = true;
      this.#held.delete(h);
      this.#pump();
    };
    w.go({
      release,
      bind: (st) => {
        if (st.removed) release();
        else st.onRemoved(release);
      },
      refused: () => {
        const capacity = h.at > 1;
        if (capacity) {
          this.#ceiling = Math.min(this.#ceiling, h.at - 1);
          this.#lastRefusal = this.#now();
        }
        release();
        return capacity;
      },
    });
  }

  // #pump lets waiters open in turn while there is room, the first that
  // fits first; a long-lived stream waits behind a request.
  #pump(): void {
    if (
      this.#waiting.length > 0 &&
      Number.isFinite(this.#ceiling) &&
      this.#held.size >= this.#ceiling &&
      this.#now() - this.#lastRefusal >= probeMs
    ) {
      // Long without a refusal: try one more.
      this.#ceiling++;
      this.#lastRefusal = this.#now();
    }
    while (this.#waiting.length > 0 && !this.#closed) {
      const w = this.#waiting[0]!;
      if (!this.#fits()) break;
      this.#waiting.shift();
      this.#grant(w);
    }
    this.#makeRoom();
    this.#schedule();
  }

  // #schedule wakes the gate to probe once probeMs passed since the last
  // refusal, while streams wait on a full gate: no stream may end to wake
  // it, long-lived ones holding every place.
  #schedule(): void {
    if (this.#waiting.length === 0 || this.#closed || this.#fits()) {
      this.#unprobe();
      return;
    }
    if (this.#probe !== undefined) return;
    const left = Math.max(0, this.#lastRefusal + probeMs - this.#now());
    this.#probe = setTimeout(() => {
      this.#probe = undefined;
      this.#pump();
    }, left);
  }

  #unprobe(): void {
    clearTimeout(this.#probe);
    this.#probe = undefined;
  }

  // #makeRoom has the newest long-lived stream that can start again give
  // its place up, where a request waits for one.
  #makeRoom(): void {
    const first = this.#waiting[0];
    if (!first || first.long || this.#fits()) return;
    let newest: Held | undefined;
    for (const h of this.#held) if (h.long && h.yield) newest = h;
    newest?.yield?.();
  }
}
