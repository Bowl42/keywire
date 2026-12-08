// Decodes protobuf messages from peers in one form only, as every keywire
// implementation does (Go: internal/strictpb).
//
// A field the message declares must have its declared wire type, appear at
// most once unless repeated, never carry its default value, and hold a
// value in range: a bool 0 or 1, an enum from 0 to 2^31-1, a string valid
// UTF-8. Fields appear in ascending order of their numbers. Integers are
// shortest-form varints. A field the message does not declare is checked
// for being well formed and then skipped, so that later versions may add
// fields; groups are refused.
import {
  type DescField,
  type DescMessage,
  fromBinary,
  type MessageShape,
  ScalarType,
} from "@bufbuild/protobuf";

export class MalformedMessage extends Error {
  constructor() {
    super("protobuf: malformed message");
  }
}

// MAX_DEPTH bounds nested messages.
const MAX_DEPTH = 8;
const MAX_FIELD = 2 ** 29 - 1;
const MAX_ENUM = 2n ** 31n - 1n;
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

// decode checks b against schema and decodes it.
export function decode<Desc extends DescMessage>(schema: Desc, b: Uint8Array): MessageShape<Desc> {
  check(b, schema);
  return fromBinary(schema, b);
}

// Closed is a stricter form, for protocols that add fields only with a new
// version (Go: strictpb.Closed): a field the message does not declare is
// refused, at most one field of a oneof appears, and each repeated field
// holds at most most(field) elements in each message holding it, counted
// before anything is allocated. open, if set, names the messages that are
// open nonetheless: a field such a message does not declare is checked for
// being well formed and skipped, and never kept.
export interface Closed {
  most(field: DescField): number;
  open?(schema: DescMessage): boolean;
}

// decodeClosed checks b against schema in the closed form and decodes it.
export function decodeClosed<Desc extends DescMessage>(
  schema: Desc,
  b: Uint8Array,
  closed: Closed,
): MessageShape<Desc> {
  check(b, schema, 0, closed);
  return fromBinary(schema, b, { readUnknownFields: false });
}

// check throws MalformedMessage unless b is schema in the one form decode
// takes, or, given closed, in the closed form.
export function check(b: Uint8Array, schema: DescMessage, depth = 0, closed?: Closed): void {
  if (depth > MAX_DEPTH) throw new MalformedMessage();
  let off = 0;
  let previous = 0;
  let run = 0;
  const oneofs: unknown[] = [];
  const open = !closed || (closed.open?.(schema) ?? false);
  while (off < b.length) {
    let tag: bigint;
    [tag, off] = varint(b, off);
    const number = Number(tag >> 3n);
    const wire = Number(tag & 7n);
    if (tag >> 3n > BigInt(MAX_FIELD) || number < 1 || number < previous)
      throw new MalformedMessage();
    const field = schema.fields.find((f) => f.number === number);
    if (field && number === previous && field.fieldKind !== "list") throw new MalformedMessage();
    if (!field && !open) throw new MalformedMessage();
    if (closed && field) {
      if (number !== previous) run = 0;
      // Fields come in ascending order, so a repeated field's elements are
      // one run.
      if (field.fieldKind === "list" && ++run > closed.most(field)) throw new MalformedMessage();
      if (field.oneof) {
        if (oneofs.includes(field.oneof)) throw new MalformedMessage();
        oneofs.push(field.oneof);
      }
    }
    previous = number;
    let v = 0n;
    let value: Uint8Array | undefined;
    switch (wire) {
      case 0:
        [v, off] = varint(b, off);
        break;
      case 1:
      case 5: {
        const size = wire === 1 ? 8 : 4;
        if (b.length - off < size) throw new MalformedMessage();
        off += size;
        break;
      }
      case 2: {
        [v, off] = varint(b, off);
        if (v > BigInt(b.length - off)) throw new MalformedMessage();
        value = b.subarray(off, off + Number(v));
        off += Number(v);
        break;
      }
      default:
        throw new MalformedMessage();
    }
    if (field) checkField(field, wire, v, value, depth, closed);
  }
}

function checkField(
  field: DescField,
  wire: number,
  v: bigint,
  value: Uint8Array | undefined,
  depth: number,
  closed: Closed | undefined,
): void {
  const list = field.fieldKind === "list";
  const kind = list ? field.listKind : field.fieldKind;
  if (kind === "message") {
    const message =
      field.fieldKind === "list"
        ? field.message
        : field.fieldKind === "message"
          ? field.message
          : undefined;
    if (wire !== 2 || !message) throw new MalformedMessage();
    check(value!, message, depth + 1, closed);
    return;
  }
  if (kind === "enum") {
    if (wire !== 0 || v > MAX_ENUM || (v === 0n && !list)) throw new MalformedMessage();
    return;
  }
  if (kind !== "scalar") throw new MalformedMessage();
  const scalar =
    field.fieldKind === "list" || field.fieldKind === "scalar" ? field.scalar : undefined;
  switch (scalar) {
    case ScalarType.BOOL:
      if (wire !== 0 || v > 1n || (v === 0n && !list)) throw new MalformedMessage();
      return;
    case ScalarType.INT64:
    case ScalarType.UINT64:
      if (wire !== 0 || (v === 0n && !list)) throw new MalformedMessage();
      return;
    case ScalarType.UINT32:
      if (wire !== 0 || v > 0xffffffffn || (v === 0n && !list)) throw new MalformedMessage();
      return;
    case ScalarType.STRING:
      if (wire !== 2 || (value!.length === 0 && !list)) throw new MalformedMessage();
      try {
        utf8.decode(value);
      } catch {
        throw new MalformedMessage();
      }
      return;
    case ScalarType.BYTES:
      if (wire !== 2 || (value!.length === 0 && !list)) throw new MalformedMessage();
      return;
    default:
      // keywire's messages use no other kind.
      throw new MalformedMessage();
  }
}

// varint decodes a shortest-form varint at off.
function varint(b: Uint8Array, off: number): [bigint, number] {
  let v = 0n;
  for (let i = 0; i < 10 && off + i < b.length; i++) {
    const c = b[off + i]!;
    if (i === 9 && c > 1) break;
    v |= BigInt(c & 0x7f) << BigInt(7 * i);
    if (c < 0x80) {
      if (i > 0 && c === 0) break;
      return [v, off + i + 1];
    }
  }
  throw new MalformedMessage();
}
