import { bytesToHex } from "@noble/hashes/utils.js";
import { type Conn, openServiceStream, registerService } from "./conn.ts";
import { FramedStream } from "./framed-stream.ts";
import { ResetError } from "./mux/errors.ts";
import { CODE_CANCEL, CODE_REFUSED } from "./mux/frame.ts";
import type { Stream } from "./mux/stream.ts";
import type { Bytes } from "./noise/crypto.ts";
import type { Roster } from "./roster/state.ts";
import { validEndpoint } from "./urls.ts";

// Signed records keep two bootstrap URLs. Hints extend them without
// changing the records understood by older peers.
export const MAX_RELAYS = 256;
const LIFETIME = 600;
const MAX_BYTES = 36 << 10;
interface Hint {
  urls: string[];
  ttl: number;
  expires?: number;
}

export class RelayHints {
  readonly #owners = new Map<string, Hint>();
  constructor(private readonly roster: Roster) {}

  urls(key: Bytes, signed: string[]): string[] {
    const id = bytesToHex(key);
    const hint = this.#owners.get(id);
    if (!hint) return signed.slice();
    if ((hint.expires ?? 0) <= Date.now() / 1000) {
      this.#owners.delete(id);
      return signed.slice();
    }
    return [...new Set([...signed, ...hint.urls])].slice(0, MAX_RELAYS);
  }

  attach(conn: Conn, local: Bytes, remote: Bytes): void {
    let closed = false;
    let serving = false;
    let timer: ReturnType<typeof setTimeout>;
    const active = new Set<Stream>();
    const admitted = () =>
      this.roster.admitted(local, Date.now()) && this.roster.admitted(remote, Date.now());
    const exchange = async (stream: Stream, opener: boolean) => {
      active.add(stream);
      const timeout = setTimeout(() => stream.reset(CODE_CANCEL), 10_000);
      try {
        if (!admitted()) throw new Error("keywire: relay hints require membership");
        const path = new FramedStream(stream);
        // TypeScript clients do not register on relays.
        const send = () =>
          path.send(new TextEncoder().encode(JSON.stringify({ urls: [], ttl: LIFETIME })));
        if (opener) send();
        const bytes = await path.read();
        if (bytes.length > MAX_BYTES) throw new Error("keywire: relay hint too large");
        const hint: Hint = JSON.parse(new TextDecoder().decode(bytes));
        const now = Math.floor(Date.now() / 1000);
        if (
          !hint ||
          !Array.isArray(hint.urls) ||
          hint.urls.length > MAX_RELAYS ||
          new Set(hint.urls).size !== hint.urls.length ||
          !hint.urls.every((url) => typeof url === "string" && validEndpoint(url)) ||
          !Number.isSafeInteger(hint.ttl) ||
          hint.ttl <= 0 ||
          hint.ttl > LIFETIME ||
          !admitted()
        )
          throw new Error("keywire: invalid relay hint");
        const owner = this.roster
          .owners()
          .find((o) => bytesToHex(o.noiseKey) === bytesToHex(remote));
        if (!owner && hint.urls.length) throw new Error("keywire: only owners advertise relays");
        if (!opener) send();
        await stream.closeWrite();
        if ((await stream.read()) !== null) throw new Error("keywire: trailing relay hint data");
        if (owner) {
          const owners = new Set(this.roster.owners().map((o) => bytesToHex(o.noiseKey)));
          for (const [id, h] of this.#owners)
            if (!owners.has(id) || (h.expires ?? 0) <= now) this.#owners.delete(id);
          const id = bytesToHex(remote);
          if (!this.#owners.has(id) && this.#owners.size >= 32)
            throw new Error("keywire: too many relay owners");
          this.#owners.set(id, { ...hint, expires: now + hint.ttl });
        }
      } catch (error) {
        stream.reset(CODE_CANCEL);
        throw error;
      } finally {
        clearTimeout(timeout);
        active.delete(stream);
      }
    };
    registerService(conn, 9, (stream) => {
      if (closed || serving) {
        stream.reset(CODE_CANCEL);
        return;
      }
      serving = true;
      void exchange(stream, false)
        .catch(() => {})
        .finally(() => {
          serving = false;
        });
    });
    let backoff = 1000;
    const refresh = async () => {
      if (closed) return;
      let delay: number;
      try {
        await exchange(openServiceStream(conn, 9), true);
        delay = 60_000;
        backoff = 1000;
      } catch (error) {
        if (error instanceof ResetError && error.code === CODE_REFUSED) {
          delay = 600_000;
        } else {
          delay = backoff;
          backoff = Math.min(backoff * 2, 60_000);
        }
      }
      if (!closed) timer = setTimeout(() => void refresh(), delay);
    };
    void conn.closed.then(() => {
      closed = true;
      clearTimeout(timer);
      for (const stream of active) stream.reset(CODE_CANCEL);
    });
    void refresh();
  }
}
