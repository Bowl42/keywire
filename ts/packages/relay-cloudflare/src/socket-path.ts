import type { Bytes } from "@bowl42/keywire";
import type { RelayPath } from "@bowl42/keywire/relay-server";

// maxBuffered bounds the bytes received and not yet read: the mux's
// connection window and an allowance for control frames.
const maxBuffered = (4 << 20) + (1 << 20);
// closeReplaced closes a registration that a newer one with the same key
// took over, as the Go client reads it.
const closeReplaced = 4001;

// SocketPath carries a relay session over a WebSocket its Durable Object
// accepted for hibernation, which hands it each event.
export class SocketPath implements RelayPath {
  readonly ws: WebSocket;
  readonly #end: () => void;
  #inbox: Bytes[] = [];
  #buffered = 0;
  #waiter: (() => void) | undefined;
  #err: Error | undefined;
  #onError: (err: Error) => void = () => {};

  // end hears once that the path ended, from either side.
  constructor(
    ws: WebSocket,
    end: () => void,
    private readonly transit = false,
  ) {
    this.ws = ws;
    this.#end = end;
  }

  message(data: ArrayBuffer | string): void {
    if (this.#err) return;
    if (typeof data === "string") {
      this.#fail(new Error("ws: text message"));
      return;
    }
    const b = new Uint8Array(data);
    this.#buffered += b.length;
    if (
      this.#buffered > maxBuffered ||
      (this.transit && (this.#inbox.length >= 8 || b.length < 16 || b.length > 16400))
    ) {
      this.#fail(new Error("ws: peer exceeded buffer limit"));
      return;
    }
    this.#inbox.push(b);
    this.#wake();
  }

  // ended is the socket's close or error.
  ended(why: string): void {
    this.#fail(new Error(`ws: ${why}`));
  }

  set onError(fn: (err: Error) => void) {
    this.#onError = fn;
    if (this.#err) fn(this.#err);
  }

  async read(): Promise<Bytes> {
    for (;;) {
      const b = this.tryRead();
      if (b) return b;
      await new Promise<void>((resolve) => (this.#waiter = resolve));
    }
  }

  tryRead(): Bytes | undefined {
    if (this.#err) throw this.#err;
    const b = this.#inbox.shift();
    if (b) this.#buffered -= b.length;
    return b;
  }

  send(b: Bytes): void {
    if (this.#err) throw this.#err;
    this.ws.send(b);
  }

  // workerd does not report what it has yet to send; the mux's windows bound it.
  get pending(): number {
    return 0;
  }

  close(): void {
    this.#fail(new Error("ws: closed locally"), 1000, "");
  }

  closeReplaced(): void {
    this.#fail(new Error("ws: replaced"), closeReplaced, "replaced");
  }

  #fail(err: Error, code?: number, reason?: string): void {
    if (this.#err) return;
    this.#err = err;
    this.#inbox = [];
    try {
      this.ws.close(code ?? 1011, reason ?? "");
    } catch {
      // Already closed by the other end.
    }
    this.#wake();
    this.#end();
    this.#onError(err);
  }

  #wake(): void {
    const w = this.#waiter;
    this.#waiter = undefined;
    w?.();
  }
}
