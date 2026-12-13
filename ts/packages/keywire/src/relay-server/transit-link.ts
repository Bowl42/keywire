import { equalBytes } from "../guest/equal-bytes.ts";
import { type Bytes, concat, type Keypair } from "../noise/crypto.ts";
import { Handshake } from "../noise/handshake.ts";

const empty = new Uint8Array();
const chunk = 16384;
export interface Transport {
  read(): Promise<Bytes>;
  send(frame: Bytes): Promise<void>;
}
export function requireTransit(ok: unknown): asserts ok {
  if (!ok) throw new Error("keywire: invalid transit circuit");
}

export function validTicket(t: Bytes) {
  const end = Number(new DataView(t.buffer, t.byteOffset).getBigUint64(32));
  const now = Date.now();
  return (
    t.length === 73 &&
    t[72]! <= 1 &&
    t.subarray(0, 16).some(Boolean) &&
    end > now &&
    end - now <= 15000
  );
}

export async function acceptLink(
  path: Transport,
  binding: Bytes,
  key: Keypair,
  abort: () => void,
  first?: Bytes,
  ticket?: Bytes,
) {
  const msg = await path.read();
  const t = msg.slice(0, 73);
  requireTransit(msg.length === 169 && validTicket(t) && (!ticket || equalBytes(t, ticket)));
  const hs = await Handshake.create({
    initiator: false,
    pattern: "IK",
    static: key,
    prologue: concat(binding, Uint8Array.of(ticket ? 3 : 2), t),
  });
  requireTransit(
    (await hs.readMessage(msg.subarray(73))).length === 0 &&
      hs.remoteStatic &&
      equalBytes(hs.remoteStatic, first ?? t.subarray(40, 72)),
  );
  await path.send(await hs.writeMessage(empty));
  const link = new Link(path, hs, abort, ticket ? chunk - 20 : chunk);
  return { link, t, hs };
}

// Exactly one reader and writer per direction. The read pump must keep
// processing credits even while the consumer waits for its downstream.
export class Link {
  readonly #path: Transport;
  readonly #keys: ReturnType<Handshake["ciphers"]>;
  readonly #size: number;
  #pending = 0;
  #queue: Bytes[] = [];
  #closed = false;
  #writer: (() => void) | undefined;
  #reader: (() => void) | undefined;
  #sending = Promise.resolve();
  constructor(path: Transport, hs: Handshake, abort: () => void, size: number) {
    this.#path = path;
    this.#keys = hs.ciphers();
    this.#size = size;
    void this.#receive().catch(abort);
  }
  close() {
    this.#closed = true;
    this.#reader?.();
    this.#writer?.();
  }
  async #receive() {
    while (!this.#closed) {
      const b = await this.#path.read();
      requireTransit(b.length <= this.#size + 16);
      const data = await this.#keys.recv.decryptWithAd(empty, b);
      if (data.length === 0) {
        requireTransit(this.#pending > 0);
        this.#pending--;
        this.#writer?.();
      } else {
        requireTransit(this.#queue.length < 2);
        this.#queue.push(data);
        this.#reader?.();
      }
    }
  }
  #frame(b: Bytes) {
    this.#sending = this.#sending.then(async () => {
      requireTransit(!this.#closed);
      await this.#path.send(await this.#keys.send.encryptWithAd(empty, b));
    });
    return this.#sending;
  }
  // Refusals precede teardown. Let the caller consume the status before
  // resetting the carrier, bounded by the existing setup deadline. 0 is
  // refused, 2 busy, 3 unreachable.
  async refuse(status: 0 | 2 | 3) {
    await this.write(Uint8Array.of(status));
    if (this.#pending) await this.#waitCredit();
  }
  async #waitCredit() {
    requireTransit(!this.#closed);
    // Nested acknowledgements can themselves wait for outer credit,
    // outside either payload copier's write timeout.
    const timer = setTimeout(() => this.close(), 30000);
    try {
      await new Promise<void>((resolve) => {
        this.#writer = resolve;
      });
      requireTransit(!this.#closed);
    } finally {
      clearTimeout(timer);
      this.#writer = undefined;
    }
  }
  async write(data: Bytes) {
    for (let pos = 0; pos < data.length; pos += this.#size) {
      if (this.#pending === 2) await this.#waitCredit();
      requireTransit(!this.#closed);
      this.#pending++;
      await this.#frame(data.subarray(pos, pos + this.#size));
    }
  }
  async read(max = chunk) {
    if (!this.#queue.length && !this.#closed)
      await new Promise<void>((resolve) => {
        this.#reader = resolve;
      });
    requireTransit(!this.#closed);
    const b = this.#queue[0]!;
    if (b.length > max) {
      this.#queue[0] = b.subarray(max);
      return b.subarray(0, max);
    }
    this.#queue.shift();
    await this.#frame(empty);
    return b;
  }
  async exact(n: number) {
    const b = new Uint8Array(n);
    for (let pos = 0; pos < n; ) {
      const part = await this.read(n - pos);
      b.set(part, pos);
      pos += part.length;
    }
    return b;
  }
  async message(max = chunk) {
    const size = new DataView((await this.exact(4)).buffer).getUint32(0);
    requireTransit(size > 0 && size <= max);
    return this.exact(size);
  }
  nested(): Transport {
    return {
      // The four-byte prefix and the ciphertext share one outer frame.
      read: () => this.message(chunk - 4),
      send: async (b) => {
        const buf = new Uint8Array(4 + b.length);
        new DataView(buf.buffer).setUint32(0, b.length);
        buf.set(b, 4);
        await this.write(buf);
      },
    };
  }
}
