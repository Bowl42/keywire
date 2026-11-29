// The HTTP side of discovery: bodies and answers, as Go's discovery
// handler reads and writes them.
import type { DiscoveryNode } from "./directory.ts";

// MAX_REACH_BODY bounds a /reach body, in bytes.
export const MAX_REACH_BODY = 256;

// LookupRequest is what DiscoveryService.fetch reads of a request: a
// fetch Request is one.
export type LookupRequest = Pick<Request, "url" | "method" | "headers" | "body">;

// nodesJSON writes a nearby answer.
export function nodesJSON(list: DiscoveryNode[]): string {
  return `[${list.map(nodeJSON).join(",")}]`;
}

// text is a plain answer that holds no slot, as Go's http.Error writes it.
export function text(status: number, body: string, h: Headers): Response {
  h.set("Content-Type", "text/plain; charset=utf-8");
  h.set("X-Content-Type-Options", "nosniff");
  return new Response(`${body}\n`, { status, headers: h });
}

// answer is an answer whose slot is freed once the host has taken all of
// it, or at writeBy (ms, Date.now's clock), when its body is cut.
export function answer(
  status: number,
  body: string,
  h: Headers,
  release: () => void,
  writeBy: number,
): Response {
  if (status === 200) h.set("Content-Type", "application/json");
  else {
    h.set("Content-Type", "text/plain; charset=utf-8");
    h.set("X-Content-Type-Options", "nosniff");
  }
  const bytes = new TextEncoder().encode(body);
  let sent = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const done = () => {
    clearTimeout(timer);
    release();
  };
  const stream = new ReadableStream<Uint8Array>(
    {
      start(c) {
        timer = setTimeout(
          () => {
            release();
            try {
              c.error(new Error("discovery: write timeout"));
            } catch {
              // Already closed.
            }
          },
          Math.max(0, writeBy - Date.now()),
        );
      },
      pull(c) {
        if (!sent) {
          sent = true;
          c.enqueue(bytes);
          return;
        }
        c.close();
        done();
      },
      cancel: done,
    },
    { highWaterMark: 0 },
  );
  return new Response(stream, { status, headers: h });
}

// readBody reads at most MAX_REACH_BODY bytes of req's body within
// timeoutMs; undefined for more, for a body late or failing.
export async function readBody(
  req: LookupRequest,
  timeoutMs: number,
): Promise<Uint8Array | undefined> {
  if (!req.body) return new Uint8Array(0);
  const r = req.body.getReader();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<undefined>((resolve) => {
    timer = setTimeout(() => resolve(undefined), timeoutMs);
  });
  const out = new Uint8Array(MAX_REACH_BODY);
  let n = 0;
  try {
    for (;;) {
      const next = r.read();
      next.catch(() => {});
      const got = await Promise.race([next, late]);
      if (!got) return undefined;
      if (got.done) return out.slice(0, n);
      if (got.value.length > MAX_REACH_BODY - n) return undefined;
      out.set(got.value, n);
      n += got.value.length;
    }
  } catch {
    return undefined;
  } finally {
    clearTimeout(timer);
    r.cancel().catch(() => {});
  }
}

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

// reachBody reads the one form a /reach body takes: a JSON object with the
// single key "code", a string without escapes or control characters, and
// JSON white space alone around tokens; valid UTF-8 without a byte order
// mark. undefined for anything else.
export function reachBody(b: Uint8Array): string | undefined {
  if (b.length > MAX_REACH_BODY) return undefined;
  try {
    utf8.decode(b);
  } catch {
    return undefined;
  }
  let i = 0;
  const ws = () => {
    while (i < b.length && (b[i] === 0x20 || b[i] === 0x09 || b[i] === 0x0a || b[i] === 0x0d)) i++;
  };
  const lit = (c: number) => {
    if (b[i] !== c) return false;
    i++;
    return true;
  };
  const str = (): string | undefined => {
    if (b[i] !== 0x22) return undefined;
    const start = i + 1;
    for (let j = start; j < b.length; j++) {
      const c = b[j]!;
      if (c === 0x22) {
        i = j + 1;
        return utf8.decode(b.subarray(start, j));
      }
      if (c === 0x5c || c < 0x20 || c === 0x7f) return undefined;
    }
    return undefined;
  };
  ws();
  if (!lit(0x7b)) return undefined;
  ws();
  if (str() !== "code") return undefined;
  ws();
  if (!lit(0x3a)) return undefined;
  ws();
  const code = str();
  if (code === undefined) return undefined;
  ws();
  if (!lit(0x7d)) return undefined;
  ws();
  return i === b.length ? code : undefined;
}

// nodeJSON writes n as the endpoints answer it, as Go's encoder does
// without HTML escaping: U+2028 and U+2029 escaped, '<', '>' and '&' not.
export function nodeJSON(n: DiscoveryNode): string {
  return JSON.stringify({
    network: n.network,
    node: n.node,
    key: n.key,
    name: n.name,
    networkName: n.networkName,
    info: base64url(n.info),
  }).replace(/[\u2028\u2029]/g, (c) => (c === "\u2028" ? "\\u2028" : "\\u2029"));
}

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

// base64url is b's unpadded base64url.
export function base64url(b: Uint8Array): string {
  let out = "";
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i]! << 16) | ((b[i + 1] ?? 0) << 8) | (b[i + 2] ?? 0);
    const chars = Math.min(4, Math.ceil(((b.length - i) * 4) / 3));
    for (let k = 0; k < chars; k++) out += B64[(n >> (18 - 6 * k)) & 63];
  }
  return out;
}
