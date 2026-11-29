import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { ed25519 } from "@noble/curves/ed25519.js";
import { hexToBytes as h } from "@noble/hashes/utils.js";
import { describe, expect, test } from "vitest";
import vectors from "../../../../testdata/vectors/guest/tokens.json";
import { TokenKind, TokenPayloadSchema, TokenSchema } from "./gen/keywire/v1/guest_pb.ts";
import { RecordKind } from "./gen/keywire/v1/roster_pb.ts";
import { bytes, envelope, fixture, now, record } from "./guest/test-fixture.ts";
import { maxToken, verifyToken } from "./token.ts";

describe("Go token vectors", () => {
  for (const v of vectors) {
    test(v.name, () => {
      const verify = () => verifyToken(h(v.token), h(v.network), v.now_ms);
      if (v.accepted)
        expect(verify().kind).toBe(
          v.name.startsWith("invite") ? TokenKind.INVITE : TokenKind.SHARE,
        );
      else expect(verify).toThrow();
    });
  }
});

test("signed token payloads reject ambiguous encodings and preserve int64 expiry", async () => {
  const f = await fixture();
  const valid = f.token(TokenKind.SHARE);
  const payload = fromBinary(TokenSchema, valid).envelope.subarray(97);
  expect(verifyToken(valid, f.network, now)).toMatchObject({
    nodeId: f.nodeId,
    nodeKey: f.remote.publicKey,
    grantee: f.guestNetwork,
    expiresMs: 0n,
    anonymous: false,
  });
  const join = (...parts: Uint8Array[]) => new Uint8Array(parts.flatMap((p) => [...p]));
  for (const ambiguous of [
    join(payload, Uint8Array.of(0x48, 1)),
    join(payload, Uint8Array.of(8, 2)),
    join(Uint8Array.of(0x88, 0), payload.subarray(1)),
    join(Uint8Array.of(8, 0x82, 0), payload.subarray(2)),
    join(Uint8Array.of(8, 0x82, 0x80, 0x80, 0x80, 0x10), payload.subarray(2)),
    join(payload.subarray(2, 20), payload.subarray(0, 2), payload.subarray(20)),
    join(payload.subarray(0, 20), Uint8Array.of(0x18, 0), payload.subarray(20)),
    join(payload.subarray(0, 20), Uint8Array.of(0x22, 0), payload.subarray(20)),
    join(payload.subarray(0, 21), Uint8Array.of(0x90, 0), payload.subarray(22)),
    join(Uint8Array.of(10, 1, 2), payload.subarray(2)),
    join(payload, Uint8Array.of(0x80)),
  ])
    expect(() => verifyToken(f.rawToken(ambiguous), f.network, now)).toThrow();
  const farFuture = (1n << 63n) - 1n;
  expect(
    verifyToken(f.token(TokenKind.SHARE, { expiresMs: farFuture }), f.network, now).expiresMs,
  ).toBe(farFuture);
  // A verifier, not only the signer, holds an invite to a day of life.
  expect(() =>
    verifyToken(
      f.token(TokenKind.INVITE, { expiresMs: BigInt(now + 48 * 60 * 60 * 1000) }),
      f.network,
      now,
    ),
  ).toThrow();
});

test("a token needs its active, unconflicted Node owner and an entirely valid bounded chain", async () => {
  const f = await fixture();
  const encoded = f.token(TokenKind.SHARE);
  const wire = fromBinary(TokenSchema, encoded);
  const conflict = record(f.network, f.signer, {
    kind: RecordKind.OWNER_ADD,
    subjectSigningKey: ed25519.getPublicKey(bytes(11)),
    subjectNoiseKey: f.guestOwner.publicKey,
    nodeId: f.nodeId,
    name: "Conflicting owner",
  });
  for (const chain of [
    [],
    [f.genesis, conflict],
    [f.genesis, bytes(0, 1025)],
    Array(17).fill(f.genesis),
  ]) {
    const changed = toBinary(TokenSchema, create(TokenSchema, { ...wire, chain }));
    expect(() => verifyToken(changed, f.network, now)).toThrow();
  }
  expect(() =>
    verifyToken(f.token(TokenKind.SHARE, { nodeId: bytes(12, 16) }), f.network, now),
  ).toThrow();
  expect(() => verifyToken(new Uint8Array(maxToken + 1), f.network, now)).toThrow();
  const childSeed = bytes(11);
  const childKey = ed25519.getPublicKey(childSeed);
  const childNode = bytes(12, 16);
  const add = record(f.network, f.signer, {
    kind: RecordKind.OWNER_ADD,
    subjectSigningKey: childKey,
    subjectNoiseKey: f.guestOwner.publicKey,
    nodeId: childNode,
    name: "Child owner",
  });
  const removal = record(f.network, f.signer, {
    kind: RecordKind.OWNER_REMOVE,
    subjectSigningKey: childKey,
    seq: BigInt(now),
  });
  const payload = fromBinary(TokenPayloadSchema, wire.envelope.subarray(97));
  payload.nodeId = childNode;
  const childEnvelope = envelope(
    "keywire token v1",
    f.network,
    childSeed,
    toBinary(TokenPayloadSchema, payload),
  );
  const childToken = (removed: boolean) =>
    toBinary(
      TokenSchema,
      create(TokenSchema, {
        envelope: childEnvelope,
        chain: [f.genesis, add, ...(removed ? [removal] : [])],
      }),
    );
  expect(verifyToken(childToken(false), f.network, now).nodeKey).toEqual(f.guestOwner.publicKey);
  expect(() => verifyToken(childToken(true), f.network, now)).toThrow();
  const token = verifyToken(encoded, f.network, now);
  encoded.fill(0);
  expect(token.nodeKey).toEqual(f.remote.publicKey);
  expect(token.nodeId).toEqual(f.nodeId);
});

test("anonymous is signed, share-only, and has one canonical boolean encoding", async () => {
  const f = await fixture();
  const anonymous = f.token(TokenKind.SHARE, { anonymous: true, grantee: f.keypair.publicKey });
  expect(verifyToken(anonymous, f.network, now)).toMatchObject({
    anonymous: true,
    grantee: f.keypair.publicKey,
  });
  expect(() =>
    verifyToken(f.token(TokenKind.INVITE, { anonymous: true }), f.network, now),
  ).toThrow();
  const payload = fromBinary(TokenSchema, anonymous).envelope.subarray(97);
  for (const value of [0, 2]) {
    const bad = payload.slice();
    bad[bad.length - 1] = value;
    expect(() => verifyToken(f.rawToken(bad), f.network, now)).toThrow();
  }
});
