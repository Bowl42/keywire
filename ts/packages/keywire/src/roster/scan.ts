import { bytesToHex } from "@noble/hashes/utils.js";
import { RecordKind, RecordPayloadSchema } from "../gen/keywire/v1/roster_pb.ts";
import { decode } from "../strict-proto.ts";
import { validEndpoint } from "../urls.ts";
import { fail } from "./errors.ts";
import {
  maxEndpointSize,
  maxEndpoints,
  maxInteger,
  maxMemberLifetime,
  maxMeta,
  maxNameSize,
  maxOwners,
  maxRelays,
  minEndpointSize,
  nodeIdSize,
  version,
  version2,
} from "./limits.ts";
import { validSigningKey } from "./verify.ts";

export interface Payload {
  kind: RecordKind;
  seq: number;
  subjectNoiseKey: Uint8Array;
  subjectSigningKey: Uint8Array;
  expiresMs: number;
  name: string;
  meta: Uint8Array;
  endpoints: string[];
  relays: string[];
  nodeId: Uint8Array;
  temporary: boolean;
  acceptedOwnerAdds: Uint8Array[];
}

// Distinguish truncated fields from non-canonical integers before protobuf decoding.
function readVarint(b: Uint8Array, offset: number): [bigint, number] {
  let v = 0n;
  for (let i = 0; i < 10; i++) {
    if (offset + i === b.length) fail("trailing");
    const c = b[offset + i]!;
    if (i === 9 && c > 1) fail("varint");
    v |= BigInt(c & 0x7f) << BigInt(7 * i);
    if (c < 0x80) {
      if (i > 0 && c === 0) fail("varint");
      return [v, offset + i + 1];
    }
  }
  return fail("varint");
}

// lastField is the payload's highest field number per envelope version.
const lastFieldV1 = 11;
const lastFieldV2 = 12;

export function scan(b: Uint8Array, ver: number = version): Payload {
  let seen = 0;
  let previous = 0;
  const maxField = ver === version2 ? lastFieldV2 : lastFieldV1;
  let kind = RecordKind.UNSPECIFIED;
  let seq = 0;
  let expiresMs = 0;
  let noise: Uint8Array = new Uint8Array(0);
  let signing: Uint8Array = new Uint8Array(0);
  const endpoints: string[] = [];
  const relays: string[] = [];
  const accepted: string[] = [];
  let offset = 0;
  while (offset < b.length) {
    const [tag, next] = readVarint(b, offset);
    offset = next;
    const fieldBig = tag >> 3n;
    const wire = Number(tag & 7n);
    if (fieldBig < 1n || fieldBig > BigInt(maxField)) fail("field_unknown");
    const field = Number(fieldBig);
    const want = field === 1 || field === 2 || field === 5 || field === 11 ? 0 : 2;
    if (wire !== want) fail("wire_type");
    if (field === previous && field !== 7 && field !== 9 && field !== 12) fail("field_duplicate");
    if (field < previous) fail("field_order");
    previous = field;
    seen |= 1 << field;
    const [v, end] = readVarint(b, offset);
    offset = end;
    if (want === 0) {
      if (v === 0n) fail("default_encoded");
      if (field === 1) {
        if (
          (ver === version && v > 6n) ||
          (ver === version2 && v !== BigInt(RecordKind.GENESIS_RETIRE))
        )
          fail("kind");
        kind = Number(v);
      } else if (field === 11) {
        if (v !== 1n) fail("range");
      } else {
        if (v > BigInt(maxInteger)) fail("range");
        if (field === 2) seq = Number(v);
        else expiresMs = Number(v);
      }
      continue;
    }
    if (v > BigInt(b.length - offset)) fail("trailing");
    const value = b.subarray(offset, offset + Number(v));
    offset += Number(v);
    if (v === 0n && field !== 7 && field !== 9) fail("default_encoded");
    switch (field) {
      case 3:
      case 4:
        if (value.length !== 32) fail("key");
        if (field === 3) noise = value;
        else signing = value;
        break;
      case 6:
        if (!validName(value)) fail("name");
        break;
      case 7: {
        const url = endpoint(value);
        if (endpoints.length === maxEndpoints || !url || endpoints.includes(url)) fail("endpoint");
        endpoints.push(url!);
        break;
      }
      case 9: {
        const url = endpoint(value);
        if (relays.length === maxRelays || !url || relays.includes(url)) fail("endpoint");
        relays.push(url!);
        break;
      }
      case 10:
        if (value.length > maxMeta) fail("meta");
        break;
      case 8:
        if (value.length !== nodeIdSize || value.every((c) => c === 0)) fail("node_id");
        break;
      case 12: {
        if (value.length !== 32 || accepted.length === maxOwners) fail("key");
        const hex = bytesToHex(value);
        if (accepted.length > 0 && hex <= accepted[accepted.length - 1]!) fail("key");
        accepted.push(hex);
        break;
      }
    }
  }
  const [required, allowed] = presence(kind);
  for (let field = 1; field <= maxField; field++) {
    if ((required & (1 << field)) !== 0 && (seen & (1 << field)) === 0) fail("field_missing");
  }
  for (let field = 1; field <= maxField; field++) {
    if ((seen & (1 << field)) !== 0 && (allowed & (1 << field)) === 0) fail("field_forbidden");
  }
  if (noise.length !== 0 && noise.every((c) => c === 0)) fail("key");
  if (signing.length !== 0 && !validSigningKey(signing)) fail("key");
  if (kind === RecordKind.MEMBER && expiresMs > seq + maxMemberLifetime) fail("range");
  const p = decode(RecordPayloadSchema, b);
  return { ...p, seq: Number(p.seq), expiresMs: Number(p.expiresMs) };
}

function presence(kind: RecordKind): [number, number] {
  const common = (1 << 1) | (1 << 2);
  let required: number;
  switch (kind) {
    case RecordKind.MEMBER:
      required = common | (1 << 3) | (1 << 5) | (1 << 6);
      return [required, required | (1 << 4) | (1 << 10) | (1 << 11)];
    case RecordKind.REVOKE:
      required = common | (1 << 3);
      break;
    case RecordKind.OWNER_ADD:
      required = common | (1 << 3) | (1 << 4) | (1 << 6) | (1 << 8);
      break;
    case RecordKind.OWNER_REMOVE:
      required = common | (1 << 4);
      break;
    case RecordKind.NODE:
      return [common | (1 << 6), common | (1 << 6) | (1 << 7) | (1 << 9) | (1 << 10)];
    case RecordKind.NETWORK:
      required = common | (1 << 6);
      break;
    case RecordKind.GENESIS_RETIRE:
      required = common | (1 << 4) | (1 << 12);
      break;
    default:
      return [1 << 1, 1 << 1];
  }
  return [required, required];
}

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

// validName reports whether b is a name a person may be shown: 1 to
// maxNameSize bytes of UTF-8 with no control, format, line or paragraph
// separator characters, such as bidi overrides, that could make it read as
// another, and no white space at either end.
export function validName(b: Uint8Array): boolean {
  if (b.length === 0 || b.length > maxNameSize) return false;
  let name: string;
  try {
    name = utf8.decode(b);
  } catch {
    return false;
  }
  return name.trim() === name && !/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(name);
}

// endpoint is b as a ws or wss URL in the one grammar every implementation
// takes (urls.ts), or undefined.
function endpoint(b: Uint8Array): string | undefined {
  if (b.length < minEndpointSize || b.length > maxEndpointSize) return undefined;
  if (!b.every((c) => c >= 0x21 && c <= 0x7e)) return undefined;
  const s = utf8.decode(b);
  return validEndpoint(s) ? s : undefined;
}
