import { DEFAULT_DOMAIN } from "./domain.ts";
import { equalBytes as equal } from "./guest/equal-bytes.ts";
import { dialGuest, type GuestDialOptions } from "./guest.ts";
import { verifyStatementProof } from "./roster/state.ts";
import { MAX_SIGNER_PROOF, MAX_STATEMENT_SIZE, parseStatement } from "./roster/statement.ts";

const maxResponse = 1 + 2 + MAX_STATEMENT_SIZE + 1 + MAX_SIGNER_PROOF * 1538;

/** Verify the native local-discovery proof format. observedIPv4 and prefixes
 * must come from the receiving local network interface, never a remote peer.
 * Browsers cannot supply that observation and must use their local native host
 * for discovery; a signed advertisement alone grants no private dial permission.
 */
export function verifyLocalityProof(options: {
  network: Uint8Array;
  hostKey: Uint8Array;
  nonce: Uint8Array;
  observedIPv4: Uint8Array;
  prefixes: { address: Uint8Array; bits: number }[];
  response: Uint8Array;
  nowMs: number;
  domain?: string;
}): LocalityProof {
  const bad = () => new Error("keywire: invalid locality proof");
  const { response, observedIPv4: ip } = options;
  if (
    options.nonce.length !== 32 ||
    ip.length !== 4 ||
    ip[0] === 0 ||
    ip[0] === 127 ||
    ip[0]! >= 224
  )
    throw bad();
  if (!onLink(ip, options.prefixes)) throw bad();
  if (response.length < 4 || response.length > maxResponse || response[0] !== 1) throw bad();
  let offset = 1;
  const size = () => {
    if (offset + 2 > response.length) throw bad();
    const n = new DataView(response.buffer, response.byteOffset + offset, 2).getUint16(0);
    offset += 2;
    return n;
  };
  const take = (n: number) => {
    if (offset + n > response.length) throw bad();
    const bytes = response.subarray(offset, offset + n);
    offset += n;
    return bytes;
  };
  const statementSize = size();
  if (statementSize > MAX_STATEMENT_SIZE) throw bad();
  const statement = parseStatement(take(statementSize));
  const count = response[offset++];
  if (count === undefined || count > MAX_SIGNER_PROOF) throw bad();
  const records: Uint8Array[] = [];
  for (let i = 0; i < count; i++) {
    const length = size();
    if (length > 1536) throw bad();
    records.push(take(length));
  }
  if (
    offset !== response.length ||
    statement.data.length !== 50 ||
    !equal(statement.data.subarray(0, 32), options.nonce)
  )
    throw bad();
  const expected = new Uint8Array(16);
  expected[10] = 255;
  expected[11] = 255;
  expected.set(ip, 12);
  if (!equal(statement.data.subarray(32, 48), expected)) throw bad();
  const port = new DataView(statement.data.buffer, statement.data.byteOffset + 48, 2).getUint16(0);
  if (!port) throw bad();
  const peer = verifyStatementProof(
    options.network,
    statement,
    "node.locality",
    records,
    options.nowMs,
    options.domain,
  );
  if (peer.role !== "owner" || !equal(peer.noiseKey, options.hostKey)) throw bad();
  const url = `ws://${[...ip].join(".")}:${port}/ws`;
  const expiresMs = options.nowMs + 30_000;
  const address = ip.slice();
  const network = options.network.slice(),
    remote = options.hostKey.slice();
  const domain = options.domain ?? DEFAULT_DOMAIN;
  return Object.freeze({
    url,
    expiresMs,
    async dialAnonymous(opts: LocalityDialOptions, currentPrefixes: () => LocalityPrefix[]) {
      if (Date.now() >= expiresMs || !onLink(address, currentPrefixes()))
        throw new Error("keywire: locality proof expired or destination no longer on-link");
      return dialGuest(url, { ...opts, network, remote, domain, anonymous: true });
    },
  });
}

export type LocalityDialOptions = Omit<
  GuestDialOptions,
  "network" | "remote" | "domain" | "anonymous" | "guestNetwork" | "roster"
>;
/** Only a native host can supply current connected prefixes. */
export interface LocalityProof {
  readonly url: string;
  readonly expiresMs: number;
  dialAnonymous(
    options: LocalityDialOptions,
    currentPrefixes: () => LocalityPrefix[],
  ): ReturnType<typeof dialGuest>;
}

export type LocalityPrefix = { address: Uint8Array; bits: number };
function onLink(ip: Uint8Array, prefixes: LocalityPrefix[]): boolean {
  if (ip.length !== 4 || ip[0] === 0 || ip[0] === 127 || ip[0]! >= 224) return false;
  const integer = (bytes: Uint8Array) =>
    new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(0);
  const value = integer(ip);
  return prefixes.some((prefix) => {
    if (
      prefix.address.length !== 4 ||
      !Number.isInteger(prefix.bits) ||
      prefix.bits < 0 ||
      prefix.bits > 32
    )
      return false;
    const mask = prefix.bits ? (0xffffffff << (32 - prefix.bits)) >>> 0 : 0;
    const base = (integer(prefix.address) & mask) >>> 0;
    return (
      (value & mask) >>> 0 === base &&
      (prefix.bits >= 31 || (value !== base && value !== (base | ~mask) >>> 0))
    );
  });
}
