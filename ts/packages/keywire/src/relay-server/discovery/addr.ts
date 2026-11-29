// Client addresses as discovery reads them (spec/discovery.md): parsed in
// the grammar of Go's netip.ParseAddr, IPv4-mapped IPv6 unmapped and zones
// dropped, and written in one canonical text, so that equal addresses are
// equal strings.
import { canonicalIPv6 } from "../../urls.ts";

// SameNetwork is a relay's rule for which client addresses are on one
// network, so that a browser is shown the Nodes registered from its own:
// "address", the default, equal addresses (a browser and a Node behind one
// NAT); "address-or-ipv6-64", also two IPv6 addresses in one /64;
// "private", also two private, loopback or link-local addresses, which
// groups unrelated private networks and is for a relay serving one site.
export type SameNetwork = "address" | "address-or-ipv6-64" | "private";

export const SAME_NETWORK_RULES: readonly SameNetwork[] = [
  "address",
  "address-or-ipv6-64",
  "private",
];

// Addr is an address's 16 bytes, an IPv4 address mapped; v4 tells which.
export interface Addr {
  bytes: Uint8Array;
  v4: boolean;
  zone: string;
}

const MAX_ADDR_TEXT = 64;

// parseAddr reads an IPv4 or IPv6 address, the latter with an optional
// zone; undefined for anything else.
export function parseAddr(s: string): Addr | undefined {
  if (s.length === 0 || s.length > MAX_ADDR_TEXT) return undefined;
  if (s.includes(":")) return parseIPv6(s);
  const b = parseIPv4(s);
  if (!b) return undefined;
  const bytes = new Uint8Array(16);
  bytes[10] = 0xff;
  bytes[11] = 0xff;
  bytes.set(b, 12);
  return { bytes, v4: true, zone: "" };
}

function parseIPv4(s: string): Uint8Array | undefined {
  const fields = s.split(".");
  if (fields.length !== 4) return undefined;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const f = fields[i]!;
    if (!/^(0|[1-9][0-9]{0,2})$/.test(f) || Number(f) > 255) return undefined;
    out[i] = Number(f);
  }
  return out;
}

function parseIPv6(s: string): Addr | undefined {
  let zone = "";
  const pct = s.indexOf("%");
  if (pct >= 0) {
    zone = s.slice(pct + 1);
    s = s.slice(0, pct);
    if (zone === "") return undefined;
  }
  const bytes = new Uint8Array(16);
  let i = 0;
  let ellipsis = -1;
  let off = 0;
  if (s.startsWith("::")) {
    ellipsis = 0;
    off = 2;
    if (off === s.length) return { bytes, v4: false, zone };
  }
  while (i < 16) {
    // A hex field, or a trailing dotted IPv4 address.
    let end = off;
    while (end < s.length && /[0-9a-fA-F]/.test(s[end]!)) end++;
    if (end < s.length && s[end] === ".") {
      if (ellipsis < 0 && i !== 12) return undefined;
      if (i + 4 > 16) return undefined;
      const v4 = parseIPv4(s.slice(off));
      if (!v4) return undefined;
      bytes.set(v4, i);
      i += 4;
      off = s.length;
      break;
    }
    const digits = end - off;
    if (digits === 0 || digits > 4) return undefined;
    const v = Number.parseInt(s.slice(off, end), 16);
    bytes[i] = v >> 8;
    bytes[i + 1] = v & 0xff;
    i += 2;
    off = end;
    if (off === s.length) break;
    if (s[off] !== ":" || off + 1 === s.length) return undefined;
    off++;
    if (s[off] === ":") {
      if (ellipsis >= 0) return undefined;
      ellipsis = i;
      off++;
      if (off === s.length) break;
    }
  }
  if (off !== s.length) return undefined;
  if (i < 16) {
    if (ellipsis < 0) return undefined;
    const n = 16 - i;
    bytes.copyWithin(ellipsis + n, ellipsis, i);
    bytes.fill(0, ellipsis, ellipsis + n);
  } else if (ellipsis >= 0) return undefined;
  return { bytes, v4: false, zone };
}

// mapped reports whether a's 16 bytes are IPv4-mapped.
function mapped(b: Uint8Array): boolean {
  for (let i = 0; i < 10; i++) if (b[i] !== 0) return false;
  return b[10] === 0xff && b[11] === 0xff;
}

// normal unmaps IPv4-mapped IPv6 and drops any zone.
export function normal(a: Addr): Addr {
  return { bytes: a.bytes, v4: a.v4 || mapped(a.bytes), zone: "" };
}

// addrText is a's canonical text.
export function addrText(a: Addr): string {
  const b = a.bytes;
  if (a.v4) return `${b[12]}.${b[13]}.${b[14]}.${b[15]}`;
  const groups: number[] = [];
  for (let i = 0; i < 16; i += 2) groups.push((b[i]! << 8) | b[i + 1]!);
  return canonicalIPv6(groups);
}

// canonicalAddr reads s as an address and writes it normalised; "" for
// anything that is not an address.
export function canonicalAddr(s: string): string {
  const a = parseAddr(s);
  return a ? addrText(normal(a)) : "";
}

// Prefix is a normalised address and the bits that count, of its family.
export interface Prefix {
  addr: Addr;
  bits: number;
}

// parsePrefix reads a trusted proxy: an address, which is its own prefix,
// or an address and a prefix length, without a zone; an IPv4-mapped prefix
// is the IPv4 prefix it maps. undefined for anything else.
export function parsePrefix(s: string): Prefix | undefined {
  const slash = s.indexOf("/");
  const a = parseAddr(slash < 0 ? s : s.slice(0, slash));
  if (a?.zone !== "") return undefined;
  let bits = a.v4 ? 32 : 128;
  if (slash >= 0) {
    const raw = s.slice(slash + 1);
    if (!/^(0|[1-9][0-9]{0,2})$/.test(raw) || Number(raw) > bits) return undefined;
    bits = Number(raw);
  }
  const n = normal(a);
  if (n.v4 && !a.v4) bits -= 96;
  if (bits < 0) return undefined;
  return { addr: { ...n, bytes: mask(n.bytes, n.v4 ? bits + 96 : bits) }, bits };
}

function mask(b: Uint8Array, bits: number): Uint8Array {
  const out = b.slice();
  for (let i = 0; i < 16; i++) {
    const keep = Math.max(0, Math.min(8, bits - i * 8));
    out[i] = out[i]! & ((0xff << (8 - keep)) & 0xff);
  }
  return out;
}

// contains reports whether p holds a, a normalised address.
export function contains(p: Prefix, a: Addr): boolean {
  if (p.addr.v4 !== a.v4) return false;
  const m = mask(a.bytes, a.v4 ? p.bits + 96 : p.bits);
  return m.every((x, i) => x === p.addr.bytes[i]);
}

function local(a: Addr): boolean {
  const b = a.bytes;
  if (a.v4) {
    const [x, y] = [b[12]!, b[13]!];
    return (
      x === 10 ||
      (x === 172 && (y & 0xf0) === 16) ||
      (x === 192 && y === 168) ||
      x === 127 ||
      (x === 169 && y === 254)
    );
  }
  const loopback = b.subarray(0, 15).every((x) => x === 0) && b[15] === 1;
  return (b[0]! & 0xfe) === 0xfc || loopback || (b[0] === 0xfe && (b[1]! & 0xc0) === 0x80);
}

// sameNetwork reports whether a and b, client addresses in canonical text,
// are on one network by rule; an address not known ("" or not one) matches
// nothing.
export function sameNetwork(rule: SameNetwork, a: string, b: string): boolean {
  const x = parseAddr(a);
  const y = parseAddr(b);
  if (!x || !y) return false;
  const nx = normal(x);
  const ny = normal(y);
  if (nx.v4 === ny.v4 && nx.bytes.every((v, i) => v === ny.bytes[i])) return true;
  switch (rule) {
    case "address-or-ipv6-64":
      return !nx.v4 && !ny.v4 && nx.bytes.subarray(0, 8).every((v, i) => v === ny.bytes[i]);
    case "private":
      return local(nx) && local(ny);
    default:
      return false;
  }
}
