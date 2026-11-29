// The listing exchange of service 6 (spec/discovery.md): one framed
// DiscoveryListing from the Node, one framed DiscoveryResult back, both
// decoded strictly.
import { create, type DescField, toBinary } from "@bufbuild/protobuf";
import { validReach } from "../../discovery/reach.ts";
import {
  DiscoveryListingSchema,
  DiscoveryResultSchema,
  DiscoveryStatus,
} from "../../gen/keywire/discovery/v1/discovery_pb.ts";
import type { Stream } from "../../mux/stream.ts";
import { maxEnvelopeSize, minEnvelopeSize } from "../../roster/limits.ts";
import { decodeClosed } from "../../strict-proto.ts";

export { DiscoveryStatus };

// MAX_INFO bounds a listing's info, in bytes.
export const MAX_INFO = 64;
// MAX_NAME_RECORDS bounds the roster records proving the Network's name.
export const MAX_NAME_RECORDS = 4;
// MAX_REACH_TTL_MS bounds how long a relay keeps a reach code.
export const MAX_REACH_TTL_MS = 10 * 60_000;
// MAX_LISTING bounds a framed listing: four name records of the largest
// envelope with their tag and 2-byte length, and 128 bytes for the other
// fields at their bounds.
export const MAX_LISTING = MAX_NAME_RECORDS * (maxEnvelopeSize + 3) + 128;
// MAX_RESULT bounds a framed result.
export const MAX_RESULT = 128 + 16;

// WireListing is a listing as the relay checks it, its records not yet
// verified.
export interface WireListing {
  nearby: boolean;
  reach: string;
  reachTtlMs: number;
  info: Uint8Array;
  nameRecords: Uint8Array[];
}

const closedListing = {
  most: (f: DescField) => (f.name === "name_records" ? MAX_NAME_RECORDS : 0),
};

// decodeListing checks a listing's bytes against every rule but its
// records' signatures; undefined if one fails.
export function decodeListing(b: Uint8Array): WireListing | undefined {
  let m: WireListing;
  try {
    m = decodeClosed(DiscoveryListingSchema, b, closedListing);
  } catch {
    return undefined;
  }
  if (
    (m.reach !== "" && !validReach(m.reach)) ||
    (m.reach !== "" && (m.reachTtlMs < 1 || m.reachTtlMs > MAX_REACH_TTL_MS)) ||
    (m.reach === "" && m.reachTtlMs !== 0) ||
    m.info.length > MAX_INFO ||
    m.nameRecords.some((r) => r.length < minEnvelopeSize || r.length > maxEnvelopeSize)
  )
    return undefined;
  return {
    nearby: m.nearby,
    reach: m.reach,
    reachTtlMs: m.reachTtlMs,
    info: m.info,
    nameRecords: m.nameRecords,
  };
}

// empty reports whether l withdraws the listing in force.
export function emptyListing(l: WireListing): boolean {
  return !l.nearby && l.reach === "" && l.info.length === 0 && l.nameRecords.length === 0;
}

// frame prefixes b with its 4-byte big-endian length.
export function frame(b: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(4 + b.length);
  new DataView(out.buffer).setUint32(0, b.length);
  out.set(b, 4);
  return out;
}

export function encodeResult(s: DiscoveryStatus, page = ""): Uint8Array<ArrayBuffer> {
  return frame(toBinary(DiscoveryResultSchema, create(DiscoveryResultSchema, { status: s, page })));
}

// FrameInvalid is a frame past its bound, cut short, or followed by more.
export class FrameInvalid extends Error {
  constructor() {
    super("discovery: invalid listing frame");
  }
}

// readFrame reads one 4-byte big-endian length and the message, refusing a
// length past most before allocating, then requires the end of the stream.
// next is how it reads the stream: st.read, bounded in time by the caller.
export async function readFrame(
  next: () => Promise<Uint8Array | null>,
  most: number,
): Promise<Uint8Array> {
  const head = new Uint8Array(4);
  let got = 0;
  let rest: Uint8Array = new Uint8Array(0);
  while (got < 4) {
    const chunk = await next();
    if (chunk === null) throw new FrameInvalid();
    const n = Math.min(4 - got, chunk.length);
    head.set(chunk.subarray(0, n), got);
    got += n;
    rest = chunk.subarray(n);
  }
  const size = new DataView(head.buffer).getUint32(0);
  if (size > most || rest.length > size) throw new FrameInvalid();
  const b = new Uint8Array(size);
  b.set(rest);
  let off = rest.length;
  while (off < size) {
    const chunk = await next();
    if (chunk === null || chunk.length > size - off) throw new FrameInvalid();
    b.set(chunk, off);
    off += chunk.length;
  }
  for (;;) {
    const chunk = await next();
    if (chunk === null) return b;
    if (chunk.length !== 0) throw new FrameInvalid();
  }
}

// reader reads st until expired settles, which it races every read against.
export function reader(st: Stream, expired: Promise<never>): () => Promise<Uint8Array | null> {
  return () => {
    const read = st.read();
    // The read the deadline overtakes fails as the stream closes.
    read.catch(() => {});
    return Promise.race([read, expired]);
  };
}
