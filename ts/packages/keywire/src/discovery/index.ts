// keywire/discovery: a browser's side of discovery at a relay
// (spec/discovery.md). nearby lists the Nodes registered from the
// browser's own network, reach finds the Node whose reach code a person
// typed. Neither admits anything: the knock that follows proves the Node's
// key, and the person at the Node lets the device in. Only applications
// that import it carry it.
import { KeywireError } from "../errors.ts";
import { validName } from "../roster/name.ts";
import { validEndpoint } from "../urls.ts";
import { normalizeReach } from "./reach.ts";

export { normalizeReach, REACH_ALPHABET, REACH_LEN } from "./reach.ts";

// Bounds on what a relay answers: at most MAX_NEARBY Nodes, each as a Go
// relay writes it at most its keys, hex ids, two names of 64 bytes in at
// most 128 each (a '"' or '\\' escaped to two bytes), and the info's
// characters.
const MAX_NEARBY = 16;
const MAX_INFO = 64;
const MAX_NAME = 64;
const MAX_INFO_CHARS = Math.ceil((MAX_INFO * 4) / 3);
const MAX_NODE_JSON =
  '{"network":"","node":"","key":"","name":"","networkName":"","info":""}'.length +
  64 +
  32 +
  64 +
  2 * 2 * MAX_NAME +
  MAX_INFO_CHARS;
export const MAX_ANSWER = 2 + MAX_NEARBY * (MAX_NODE_JSON + 1) - 1;

// A Node a relay lists: what a browser needs to knock on it.
export interface DiscoveredNode {
  network: Uint8Array;
  node: Uint8Array;
  key: Uint8Array;
  name: string;
  // networkName is the name its listing proved; "" for none.
  networkName: string;
  // info is the application's, from the Node's listing.
  info: Uint8Array;
}

export interface LookupOptions {
  signal?: AbortSignal;
  // fetch, if given, is used in place of the global one.
  fetch?: typeof fetch;
}

// nearby lists the Nodes the relay at relay (its ws or wss URL) has
// registered from this browser's network.
export async function nearby(relay: string, opts: LookupOptions = {}): Promise<DiscoveredNode[]> {
  const answer = await ask(relay, "/nearby", { method: "GET" }, opts);
  if (answer === undefined) throw new Error("keywire: the relay does not list nearby Nodes");
  if (!Array.isArray(answer) || answer.length > MAX_NEARBY)
    throw new Error("keywire: malformed nearby answer");
  return answer.map(node);
}

// reach finds the Node whose live code typed is at the relay at relay;
// undefined for none, or for anything that is not a code, which is then
// not sent.
export async function reach(
  relay: string,
  typed: string,
  opts: LookupOptions = {},
): Promise<DiscoveredNode | undefined> {
  const code = normalizeReach(typed);
  if (code === "") return undefined;
  const answer = await ask(
    relay,
    "/reach",
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code }),
    },
    opts,
  );
  return answer === undefined ? undefined : node(answer);
}

// twin is the http or https URL of path at the relay's host.
function twin(relay: string, path: string): string {
  if (!validEndpoint(relay)) throw new Error("keywire: not a ws or wss relay URL keywire takes");
  const u = new URL(relay);
  return `${u.protocol === "wss:" ? "https:" : "http:"}//${u.host}${path}`;
}

// ask fetches path and parses its JSON answer, read to at most 16 KiB;
// undefined for 404.
async function ask(
  relay: string,
  path: string,
  init: RequestInit,
  opts: LookupOptions,
): Promise<unknown> {
  const url = twin(relay, path);
  const res = await (opts.fetch ?? fetch)(url, {
    ...init,
    signal: opts.signal ?? null,
    credentials: "omit",
    cache: "no-store",
    redirect: "error",
  });
  if (res.status === 404) {
    await res.body?.cancel();
    return undefined;
  }
  if (res.status === 429 || res.status === 503) {
    await res.body?.cancel();
    throw new KeywireError("busy", `the relay answered ${res.status}`);
  }
  if (res.status !== 200) {
    await res.body?.cancel();
    throw new Error(`keywire: the relay answered ${res.status}`);
  }
  const body = await bounded(res);
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
  } catch {
    throw new Error("keywire: malformed relay answer");
  }
}

async function bounded(res: Response): Promise<Uint8Array> {
  const reader = res.body?.getReader();
  if (!reader) return new Uint8Array(0);
  const parts: Uint8Array[] = [];
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    n += value.length;
    if (n > MAX_ANSWER) {
      await reader.cancel();
      throw new Error("keywire: the relay's answer is too large");
    }
    parts.push(value);
  }
  const out = new Uint8Array(n);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

const KEYS = ["info", "key", "name", "network", "networkName", "node"];

// node checks one Node of an answer strictly.
function node(v: unknown): DiscoveredNode {
  if (typeof v !== "object" || v === null || Array.isArray(v))
    throw new Error("keywire: malformed Node in the relay's answer");
  const o = v as Record<string, unknown>;
  const keys = Object.keys(o).sort();
  if (keys.length !== KEYS.length || keys.some((k, i) => k !== KEYS[i]))
    throw new Error("keywire: malformed Node in the relay's answer");
  const name = text(o.name);
  const networkName = text(o.networkName);
  return {
    network: hexBytes(o.network, 32),
    node: hexBytes(o.node, 16),
    key: hexBytes(o.key, 32),
    name,
    networkName,
    info: base64url(o.info),
  };
}

function text(v: unknown): string {
  if (typeof v !== "string" || (v !== "" && !validName(v)))
    throw new Error("keywire: malformed name in the relay's answer");
  return v;
}

function hexBytes(v: unknown, size: number): Uint8Array {
  if (typeof v !== "string" || v.length !== 2 * size || !/^[0-9a-f]*$/.test(v))
    throw new Error("keywire: malformed id in the relay's answer");
  const out = new Uint8Array(size);
  for (let i = 0; i < size; i++) out[i] = Number.parseInt(v.slice(2 * i, 2 * i + 2), 16);
  return out;
}

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

// base64url decodes unpadded base64url in its one canonical form, at most
// MAX_INFO bytes.
function base64url(v: unknown): Uint8Array {
  if (typeof v !== "string" || v.length % 4 === 1 || v.length > Math.ceil((MAX_INFO * 4) / 3))
    throw new Error("keywire: malformed info in the relay's answer");
  const out = new Uint8Array(Math.floor((v.length * 3) / 4));
  let bits = 0;
  let acc = 0;
  let off = 0;
  for (const c of v) {
    const d = B64.indexOf(c);
    if (d < 0) throw new Error("keywire: malformed info in the relay's answer");
    acc = (acc << 6) | d;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[off++] = (acc >> bits) & 0xff;
    }
  }
  // The bits left over must be zero, so that each value has one form.
  if ((acc & ((1 << bits) - 1)) !== 0)
    throw new Error("keywire: malformed info in the relay's answer");
  return out;
}
