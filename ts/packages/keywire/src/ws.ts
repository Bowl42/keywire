import { KeywireError } from "./errors.ts";
import type { MsgPath } from "./msg-path.ts";
import type { Bytes } from "./noise/crypto.ts";

export const SUBPROTOCOL = "keywire.v1";

// CLOSE_INCOMPATIBLE closes, with the reason INCOMPATIBLE_REASON, a
// WebSocket whose client offered another keywire version's subprotocol and
// not SUBPROTOCOL.
export const CLOSE_INCOMPATIBLE = 4002;
export const INCOMPATIBLE_REASON = "incompatible version";

// VERSION_SUBPROTOCOL matches the subprotocol of any keywire version.
const VERSION_SUBPROTOCOL = /^keywire\.v[0-9]{1,9}$/;

// chooseSubprotocol is what a server answers to the subprotocols a client
// offered: SUBPROTOCOL if offered; else the first other keywire version
// offered, on which the server closes at once with CLOSE_INCOMPATIBLE;
// else none, which the server refuses.
export function chooseSubprotocol(offered: readonly string[]): string | undefined {
  const names = offered.map((p) => p.trim());
  if (names.includes(SUBPROTOCOL)) return SUBPROTOCOL;
  return names.find((p) => VERSION_SUBPROTOCOL.test(p));
}

// CLOSE_REPLACED closes a registration that a newer one with the same key
// took over.
const CLOSE_REPLACED = 4001;

// WsPath wraps a browser WebSocket as a queue of binary messages. Incoming
// bytes beyond maxBuffered fail the path instead of growing without bound.
export class WsPath implements MsgPath {
  readonly #ws: WebSocket;
  #inbox: Bytes[] = [];
  #buffered = 0;
  #waiter: (() => void) | undefined;
  #err: Error | undefined;
  #onError: (err: Error) => void = () => {};

  private constructor(ws: WebSocket, maxBuffered: number) {
    this.#ws = ws;
    ws.onmessage = (e: MessageEvent) => {
      if (!(e.data instanceof ArrayBuffer)) return this.#fail(new Error("ws: text message"));
      const b = new Uint8Array(e.data);
      this.#buffered += b.length;
      if (this.#buffered > maxBuffered)
        return this.#fail(new Error("ws: peer exceeded buffer limit"));
      this.#inbox.push(b);
      this.#wake();
    };
    ws.onclose = (e: CloseEvent) =>
      this.#fail(
        e.code === CLOSE_INCOMPATIBLE
          ? new KeywireError("incompatible-version")
          : new Error("ws: closed"),
      );
    ws.onerror = () => this.#fail(new Error("ws: error"));
  }

  // open offers SUBPROTOCOL, which the server must choose.
  static open(
    url: string,
    maxBuffered: number,
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<WsPath> {
    signal?.throwIfAborted();
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(url, SUBPROTOCOL);
      ws.binaryType = "arraybuffer";
      const fail = (error: Error) => {
        clearTimeout(timer);
        signal?.removeEventListener("abort", abort);
        ws.onopen = ws.onerror = ws.onclose = null;
        ws.close();
        reject(error);
      };
      const abort = () => fail(new Error("ws: open cancelled"));
      const timer = setTimeout(() => fail(new Error("ws: open timed out")), timeoutMs);
      signal?.addEventListener("abort", abort, { once: true });
      ws.onopen = () => {
        clearTimeout(timer);
        signal?.removeEventListener("abort", abort);
        if (ws.protocol !== SUBPROTOCOL) {
          ws.close();
          reject(new Error(`ws: server did not accept ${SUBPROTOCOL}`));
          return;
        }
        resolve(new WsPath(ws, maxBuffered));
      };
      ws.onerror = () => fail(new Error(`ws: cannot connect to ${url}`));
      ws.onclose = () => fail(new Error("ws: closed before opening"));
    });
  }

  // accept wraps a WebSocket a server accepted, already open, its binary
  // messages delivered as ArrayBuffers.
  static accept(ws: WebSocket, maxBuffered: number): WsPath {
    return new WsPath(ws, maxBuffered);
  }

  // closeReplaced closes the socket telling the other end that a newer
  // registration of its Node took over.
  closeReplaced(): void {
    if (!this.#err) this.#ws.close(CLOSE_REPLACED, "replaced");
    this.#fail(new Error("ws: replaced"));
  }

  // onError is called once when the path fails after opening.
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

  // tryRead returns a message that has already arrived, if any.
  tryRead(): Bytes | undefined {
    if (this.#err) throw this.#err;
    const b = this.#inbox.shift();
    if (b) this.#buffered -= b.length;
    return b;
  }

  // send queues a message. The browser buffers without limit, so callers
  // check `pending` against their own bound.
  send(b: Bytes): void {
    if (this.#err) throw this.#err;
    this.#ws.send(b);
  }

  get pending(): number {
    return this.#ws.bufferedAmount;
  }

  close(): void {
    this.#fail(new Error("ws: closed locally"));
  }

  #fail(err: Error): void {
    if (this.#err) return;
    this.#err = err;
    this.#inbox = [];
    this.#ws.onmessage = this.#ws.onclose = this.#ws.onerror = null;
    this.#ws.close();
    this.#wake();
    this.#onError(err);
  }

  #wake(): void {
    const w = this.#waiter;
    this.#waiter = undefined;
    w?.();
  }
}
