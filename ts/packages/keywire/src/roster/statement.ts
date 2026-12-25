import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes } from "@noble/hashes/utils.js";
import { copyBytes } from "../bytes.ts";
import { resolveDomain } from "../domain.ts";
import type { Admission } from "./admission.ts";
import { maxCredentials, maxEnvelopeSize, memberGrace, minEnvelopeSize } from "./limits.ts";
import { fresh } from "./order.ts";
import type { Ownership } from "./ownership.ts";
import type { Role } from "./types.ts";
import { validSigningKey, verifyBytes } from "./verify.ts";

// Statement bounds (spec/roster.md, Statements).
export const STATEMENT_VERSION = 1;
const headerSize = 97;
export const MAX_PURPOSE = 64;
export const MAX_STATEMENT_DATA = 1024;
const minStatementSize = headerSize + 1 + 1;
export const MAX_STATEMENT_SIZE = headerSize + 1 + MAX_PURPOSE + MAX_STATEMENT_DATA;
export const MAX_SIGNER_PROOF = maxCredentials;

// StatementCode says why a statement did not verify, as Go's
// StatementError.Code does.
export type StatementCode =
  | "size"
  | "version"
  | "purpose"
  | "data"
  | "signer_key"
  | "signature"
  | "proof"
  | "conflict"
  | "not_signer";

export class StatementError extends Error {
  constructor(readonly code: StatementCode) {
    super(`keywire: statement: ${code}`);
  }
}

function fail(code: StatementCode): never {
  throw new StatementError(code);
}

// Signer signs statements with an Ed25519 key.
export interface Signer {
  readonly publicKey: Uint8Array;
  sign(message: Uint8Array): Promise<Uint8Array>;
}

// seedSigner is the Signer of a 32-byte Ed25519 seed, signing with
// @noble/curves. It keeps its own copy of the seed.
export function seedSigner(seed: Uint8Array): Signer {
  if (seed.length !== 32) throw new RangeError("keywire: a signing seed is 32 bytes");
  const secret = copyBytes(seed);
  const publicKey = ed25519.getPublicKey(secret);
  return {
    get publicKey() {
      return copyBytes(publicKey);
    },
    sign: async (message) => ed25519.sign(message, secret),
  };
}

// Statement is a short message a device of a Network signs: a purpose
// label of the application's and up to MAX_STATEMENT_DATA bytes.
export interface Statement {
  signer: Uint8Array;
  purpose: string;
  data: Uint8Array;
  signature: Uint8Array;
}

// Signatory is the device a statement's key stands for.
export interface Signatory {
  role: Role;
  noiseKey: Uint8Array;
  name: string;
  // node is an owner's or a service's NodeID; absent for a member.
  node?: Uint8Array;
  // app is the application a member's or service's record names, if any.
  app?: string;
}

// validPurpose reports whether p is 1 to MAX_PURPOSE bytes of a-z, 0-9,
// '.', '-' and '_'.
export function validPurpose(p: string): boolean {
  return p.length >= 1 && p.length <= MAX_PURPOSE && /^[a-z0-9._-]+$/.test(p);
}

function message(network: Uint8Array, purpose: string, data: Uint8Array, domain?: string) {
  const label = new TextEncoder().encode(purpose);
  return concatBytes(
    new TextEncoder().encode(`${resolveDomain(domain)} statement v1\x00`),
    Uint8Array.of(STATEMENT_VERSION),
    network,
    Uint8Array.of(label.length),
    label,
    data,
  );
}

// signStatement signs purpose and data with signer for network.
export async function signStatement(
  signer: Signer,
  network: Uint8Array,
  purpose: string,
  data: Uint8Array,
  domain?: string,
): Promise<Statement> {
  if (network.length !== 32) throw new RangeError("keywire: network id must be 32 bytes");
  if (!validPurpose(purpose)) fail("purpose");
  if (data.length > MAX_STATEMENT_DATA) fail("data");
  const publicKey = signer.publicKey;
  if (publicKey.length !== 32 || !validSigningKey(publicKey)) fail("signer_key");
  const signing = copyBytes(publicKey);
  const copy = copyBytes(data);
  // What the signer gives is checked before it is copied: exactly 64
  // bytes, whatever it gave.
  const signed = await signer.sign(message(network, purpose, copy, domain));
  if (!(signed instanceof Uint8Array) || signed.length !== 64) fail("signature");
  return { signer: signing, purpose, data: copy, signature: copyBytes(signed) };
}

// encodeStatement is version | signer | signature | purpose_len | purpose |
// data. A statement whose fields are out of their bounds, as one built or
// changed by hand, throws a StatementError ("purpose", "data",
// "signer_key" or "signature") before anything is allocated; statementId
// throws as it does.
export function encodeStatement(st: Statement): Uint8Array<ArrayBuffer> {
  if (!validPurpose(st.purpose)) fail("purpose");
  if (st.data.length > MAX_STATEMENT_DATA) fail("data");
  if (st.signer.length !== 32) fail("signer_key");
  if (st.signature.length !== 64) fail("signature");
  const label = new TextEncoder().encode(st.purpose);
  const out = new Uint8Array(headerSize + 1 + label.length + st.data.length);
  out[0] = STATEMENT_VERSION;
  out.set(st.signer, 1);
  out.set(st.signature, 33);
  out[headerSize] = label.length;
  out.set(label, headerSize + 1);
  out.set(st.data, headerSize + 1 + label.length);
  return out;
}

// statementId is SHA-256 of the statement's bytes.
export function statementId(st: Statement): Uint8Array {
  return sha256(encodeStatement(st));
}

// parseStatement reads a statement, checking its size, version, purpose
// and data; it verifies nothing.
export function parseStatement(b: Uint8Array): Statement {
  if (b.length < minStatementSize || b.length > MAX_STATEMENT_SIZE) fail("size");
  if (b[0] !== STATEMENT_VERSION) fail("version");
  const n = b[headerSize]!;
  const rest = b.subarray(headerSize + 1);
  if (n === 0 || n > MAX_PURPOSE || n > rest.length) fail("purpose");
  const purpose = String.fromCharCode(...rest.subarray(0, n));
  if (!validPurpose(purpose)) fail("purpose");
  if (rest.length - n > MAX_STATEMENT_DATA) fail("data");
  return {
    signer: copyBytes(b.subarray(1, 33)),
    signature: copyBytes(b.subarray(33, 97)),
    purpose,
    data: copyBytes(rest.subarray(n)),
  };
}

// checkStatement checks st's purpose (its form, then that it is the one
// expected), data, signer key and signature.
export function checkStatement(
  st: Statement,
  network: Uint8Array,
  purpose: string,
  domain?: string,
): void {
  if (!validPurpose(st.purpose) || st.purpose !== purpose) fail("purpose");
  if (st.data.length > MAX_STATEMENT_DATA) fail("data");
  if (st.signer.length !== 32 || !validSigningKey(st.signer)) fail("signer_key");
  if (!verifyBytes(st.signer, st.signature, message(network, st.purpose, st.data, domain)))
    fail("signature");
}

// statementSigner is who signing stands for at nowMs: an admitted owner
// with that key, or the one admitted member or service, unexpired with no
// grace, whose highest record names it (Go: State.StatementSigner).
export function statementSigner(
  admitted: Map<string, Admission>,
  graph: Ownership,
  signing: Uint8Array,
  nowMs: number,
): Signatory {
  const key = bytesToHex(signing);
  let others = 0;
  let other: Signatory | undefined;
  let otherExpires = 0;
  let owner: Signatory | undefined;
  for (const [noise, a] of admitted) {
    if (a.record.signing !== key) continue;
    if (a.role !== "owner") {
      if (!fresh(a.expires, nowMs, memberGrace)) continue;
      others++;
      other = {
        role: a.role,
        noiseKey: hexToBytes(noise),
        name: a.name,
        ...(a.role === "service" && { node: a.record.p.nodeId.slice() }),
        ...(a.record.p.app && { app: a.record.p.app }),
      };
      otherExpires = a.expires;
    } else {
      owner = {
        role: "owner",
        noiseKey: hexToBytes(noise),
        name: a.name,
        node: a.record.p.nodeId.slice(),
      };
    }
  }
  if (others > 1 || (others === 1 && graph.ever.has(key))) fail("conflict");
  if (owner) return owner;
  if (others === 1 && fresh(otherExpires, nowMs, 0)) return other!;
  fail("not_signer");
}

// checkProof checks a signer proof's shape before any record is parsed.
export function checkProof(proof: Uint8Array[]): void {
  if (proof.length === 0 || proof.length > MAX_SIGNER_PROOF) fail("proof");
  if (proof.some((r) => r.length < minEnvelopeSize || r.length > maxEnvelopeSize)) fail("proof");
}
