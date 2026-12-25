// Check reads network-services.json with a reader written from
// spec/drafts/network-services.md, not from gen.go, and fails where the two
// disagree. It needs Node alone:
//
//	node testdata/vectors/draft/check.mjs
import { createHash, createPublicKey, verify as edVerify } from "node:crypto";
import { readFileSync } from "node:fs";

const v = JSON.parse(readFileSync(new URL("network-services.json", import.meta.url), "utf8"));
const un = (h) => Buffer.from(h, "hex");
const ascii = (s) => Buffer.from(s, "latin1");
const network = un(v.network_id);
const owner = v.keys.owner;
const DAY = 86400000;
let checks = 0;
function same(got, want, name) {
  checks++;
  if (JSON.stringify(got) !== JSON.stringify(want))
    throw new Error(`${name}: got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
}
function verify(key, message, signature) {
  const der = Buffer.concat([un("302a300506032b6570032100"), key]);
  return edVerify(null, message, createPublicKey({ key: der, format: "der", type: "spki" }), signature);
}
const validApp = (b) => b.length >= 1 && b.length <= 64 && /^[a-z0-9._-]+$/.test(b.toString("latin1"));

for (const { pattern, prologue } of v.prologues) {
  const head = Buffer.concat([ascii("keywire"), Buffer.from([0, 1, pattern])]);
  same(prologue, Buffer.concat(pattern === 6 ? [head] : [head, network]).toString("hex"), `prologue ${pattern}`);
}

for (const c of v.domains) {
  const input = Buffer.concat([ascii(`${c.domain} network v1`), Buffer.from([0]), un(c.genesis_pub)]);
  const id = createHash("sha256").update(input).digest("hex");
  same(/^[!-~]{1,64}$/.test(c.domain) && id === c.network_id, c.ok, `domain: ${c.name}`);
}

// kind: [required, allowed] field numbers.
const fieldsOf = {
  1: [[1, 2, 3, 5, 6], [4, 10, 11, 13]],
  2: [[1, 2, 3], []],
  4: [[1, 2, 4], []],
  5: [[1, 2, 6], [7, 9, 10, 14]],
  8: [[1, 2, 3, 4, 5, 6, 8, 13], [10]],
};
function readRecord(bytes) {
  if (bytes.length < 98 || bytes.length > 1536) return { code: "size" };
  if (bytes[0] !== 1) return { code: "version" };
  const signer = bytes.subarray(1, 33);
  const body = bytes.subarray(97);
  const signed = Buffer.concat([ascii("keywire roster v1"), Buffer.from([0, 1]), network, body]);
  if (!verify(signer, signed, bytes.subarray(33, 97))) return { code: "signature" };
  let at = 0;
  const varint = () => {
    let value = 0;
    for (let scale = 1; ; scale *= 128) {
      const b = body[at++];
      value += (b & 127) * scale;
      if (b < 128) return value;
    }
  };
  const fields = new Map();
  let last = 0;
  while (at < body.length) {
    const tag = varint();
    const number = Math.floor(tag / 8);
    const wire = tag % 8;
    if (number < 1 || number > 14) return { code: "field_unknown" };
    if (wire !== ([1, 2, 5, 11].includes(number) ? 0 : 2)) return { code: "wire_type" };
    if (number === last && ![7, 9, 12, 14].includes(number)) return { code: "field_duplicate" };
    if (number < last) return { code: "field_order" };
    last = number;
    if (wire === 0) {
      const value = varint();
      if (value === 0) return { code: "default_encoded" };
      if (number === 1 && value > 8) return { code: "kind" };
      fields.set(number, [value]);
      continue;
    }
    const length = varint();
    if (at + length > body.length) return { code: "trailing" };
    const value = body.subarray(at, at + length);
    at += length;
    if (length === 0) return { code: "default_encoded" };
    if (number === 13 && !validApp(value)) return { code: "app" };
    if (number === 14 && length !== 32) return { code: "relay_id" };
    fields.set(number, [...(fields.get(number) ?? []), value]);
  }
  const kind = fields.get(1)?.[0];
  if (!fieldsOf[kind]) return { code: "field_missing" };
  const [required, allowed] = fieldsOf[kind];
  if (required.some((n) => !fields.has(n))) return { code: "field_missing" };
  if ([...fields.keys()].some((n) => !required.includes(n) && !allowed.includes(n))) return { code: "field_forbidden" };
  if (fields.has(14) && fields.get(14).length !== (fields.get(9) ?? []).length) return { code: "relay_id" };
  const life = { 1: 31 * DAY, 8: 45 * DAY }[kind];
  if (life && fields.get(5)[0] > fields.get(2)[0] + life) return { code: "range" };
  // An owner signs any kind; a service its own node record alone.
  if (signer.toString("hex") !== owner && !(kind === 5 && signer.toString("hex") === v.keys.service))
    return { code: "not_owner" };
  return { app: fields.get(13)?.[0].toString("latin1") };
}
for (const c of v.records) same(readRecord(un(c.bytes)), c.code ? { code: c.code } : { app: c.app }, `record: ${c.name}`);

function readHeader(b) {
  if (b[0] !== 10 || b.length < 3) return { ok: false };
  const end = 3 + b[2];
  const app = b.subarray(3, end);
  if (b.length <= end || !validApp(app)) return { ok: false };
  return { ok: true, app: app.toString("latin1"), service: b[end], data: b.subarray(end + 1).toString("hex") };
}
for (const c of v.stream_headers) {
  const want = c.ok ? { ok: true, app: c.app, service: c.service ?? 0, data: c.data ?? "" } : { ok: false };
  same(readHeader(un(c.bytes)), want, `stream header: ${c.name}`);
}

function readStatement(b, app, purpose) {
  if (b[0] !== 2) return "version";
  const gotApp = b.subarray(98, 98 + b[97]);
  if (!validApp(gotApp) || gotApp.toString("latin1") !== app) return "app";
  const at = 98 + b[97];
  const gotPurpose = b.subarray(at + 1, at + 1 + b[at]);
  if (!validApp(gotPurpose) || gotPurpose.toString("latin1") !== purpose) return "purpose";
  if (b.length - at - 1 - b[at] > 1024) return "data";
  const signed = Buffer.concat([ascii("keywire statement v2"), Buffer.from([0, 2]), network, b.subarray(97)]);
  return verify(b.subarray(1, 33), signed, b.subarray(33, 97)) ? undefined : "signature";
}
for (const c of v.statements)
  same(readStatement(un(c.bytes), c.expected_app, c.expected_purpose), c.code, `statement: ${c.name}`);

const card = un(v.relay_card);
same(card.length, 137, "relay card size");
same(
  verify(card.subarray(1, 33), Buffer.concat([ascii("keywire relay card v1"), Buffer.from([0]), card.subarray(97)]), card.subarray(33, 97)),
  true,
  "relay card signature",
);

function tunnelAllowed(c) {
  const me = v.keys.relay_c;
  const via = c.path.at(-1);
  if (c.path.length < 1 || c.path.length > 3) return false;
  if (new Set(c.path).size !== c.path.length || c.path.includes(me)) return false;
  if (c.path.length === 1) return true;
  if (!c.permit) return false;
  const b = un(c.permit);
  const body = b.subarray(97);
  if (b[0] !== 1 || b.subarray(1, 33).toString("hex") !== me || body.length < 50) return false;
  if (!verify(b.subarray(1, 33), Buffer.concat([ascii("keywire relay permit v1"), Buffer.from([0]), body]), b.subarray(33, 97)))
    return false;
  const expires = Number(body.readBigUInt64BE(8));
  const hops = body[48];
  const count = body[49];
  if (expires <= c.now || expires > c.now + DAY || hops < 1 || hops > 3) return false;
  if (count > 32 || body.length !== 50 + 32 * count) return false;
  if (body.subarray(16, 48).toString("hex") !== via || c.path.length - 1 > hops) return false;
  const audience = Array.from({ length: count }, (_, i) => body.subarray(50 + 32 * i, 82 + 32 * i).toString("hex"));
  return count === 0 || audience.includes(c.path[0]);
}
for (const c of v.relay_tunnels) same(tunnelAllowed(c), c.ok, `relay tunnel: ${c.name}`);

for (const c of v.dialer) {
  let reads;
  for (const { event, then_dials } of c.steps) {
    if (event === "completed_with_bit_3") reads = true;
    if (event === "completed_without_bit_3") reads = false;
    same(!c.legacy_app || c.service_record || reads ? 0x11 : 0x01, then_dials, `dialer: ${c.name}, ${event}`);
  }
}
console.log(`${checks} checks passed`);
