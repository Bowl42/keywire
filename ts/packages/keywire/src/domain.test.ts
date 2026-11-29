import { create, type MessageInitShape, toBinary } from "@bufbuild/protobuf";
import { ed25519 } from "@noble/curves/ed25519.js";
import { expect, inject, test } from "vitest";
import { resolveDomain } from "./domain.ts";
import { TokenKind, TokenPayloadSchema, TokenSchema } from "./gen/keywire/v1/guest_pb.ts";
import { RecordKind, RecordPayloadSchema } from "./gen/keywire/v1/roster_pb.ts";
import { MAX_NAME_RECORDS } from "./guest/invite.ts";
import { bytes, envelope, now } from "./guest/test-fixture.ts";
import { dialGuest } from "./guest.ts";
import { importKeypair } from "./noise/import.ts";
import { fromHex } from "./noise/testutil.ts";
import { networkID } from "./roster/envelope.ts";
import { Roster } from "./roster/state.ts";
import { verifyToken } from "./token.ts";

const a = "example.alpha";
const b = "example.beta";

test("validates signature domains before allocation", () => {
  for (const value of ["", "has space", "nul\x00", "line\n", "é", "\x7f", "a".repeat(65)])
    expect(() => resolveDomain(value)).toThrow();
  for (const value of ["!~", "a".repeat(64), a]) expect(resolveDomain(value)).toBe(value);
  expect(resolveDomain()).toBe("keywire");
});

test("network IDs, records and tokens separate domains", () => {
  const seed = bytes(1);
  const pub = ed25519.getPublicKey(seed);
  const network = networkID(pub, a);
  expect(network).not.toEqual(networkID(pub, b));
  expect(network).not.toEqual(networkID(pub));
  const nodeId = bytes(2, 16);
  const payload = toBinary(
    RecordPayloadSchema,
    create(RecordPayloadSchema, {
      kind: RecordKind.OWNER_ADD,
      seq: 1n,
      subjectSigningKey: pub,
      subjectNoiseKey: bytes(3),
      nodeId,
      name: "Owner",
    }),
  );
  const record = envelope(`${a} roster v1`, network, seed, payload);
  expect(Roster.open(network, [record], now, a).owners()).toHaveLength(1);
  // Keep network fixed so this checks the signature namespace itself.
  expect(() => Roster.open(network, [record], now, b)).toThrow(/signature/);
  for (const kind of [TokenKind.INVITE, TokenKind.SHARE]) {
    const tokenPayload = toBinary(
      TokenPayloadSchema,
      create(TokenPayloadSchema, {
        kind,
        nodeId,
        shareId: bytes(4, 16),
        grant: bytes(5, 1),
        ...(kind === TokenKind.INVITE
          ? { inviteKey: pub, expiresMs: BigInt(now + 60000) }
          : { grantee: bytes(6) }),
      }),
    );
    const token = toBinary(
      TokenSchema,
      create(TokenSchema, {
        envelope: envelope(`${a} token v1`, network, seed, tokenPayload),
        chain: [record],
      }),
    );
    expect(verifyToken(token, network, now, a).kind).toBe(kind);
    expect(() => verifyToken(token, network, now, b)).toThrow();
  }
});

test("non-default domain interoperates with Go records, tokens and invite redemption", async () => {
  const peer = inject("echo");
  const domain = peer.domain;
  const network = fromHex(peer.domainNetwork);
  expect(networkID(fromHex(peer.domainGenesisKey), domain)).toEqual(network);
  const records = peer.domainCredentials.split(",").map(fromHex);
  expect(Roster.open(network, records, Date.now(), domain).owners()).toHaveLength(1);
  expect(() => Roster.open(network, records, Date.now())).toThrow();
  const invite = fromHex(peer.domainInvite);
  expect(verifyToken(invite, network, Date.now(), domain).kind).toBe(TokenKind.INVITE);
  expect(() => verifyToken(invite, network, Date.now())).toThrow();
  const keypair = await importKeypair(fromHex(peer.clientPkcs8), fromHex(peer.clientPublic));
  const conn = await dialGuest(peer.domainURL, {
    app: "interop",
    domain,
    network,
    keypair,
    remote: fromHex(peer.domainKey),
    anonymous: true,
  });
  try {
    const share = await conn.acceptInvite(invite, fromHex(peer.domainInviteSeed));
    expect(verifyToken(share, network, Date.now(), domain).kind).toBe(TokenKind.SHARE);
    expect(() => verifyToken(share, network, Date.now())).toThrow();
  } finally {
    conn.close();
  }
});

test("a Go Node verifies the name a signed-in guest's TS roster proves", async () => {
  const peer = inject("echo");
  const domain = peer.domain;
  const network = fromHex(peer.domainNetwork);
  const keypair = await importKeypair(fromHex(peer.clientPkcs8), fromHex(peer.clientPublic));
  const seed = bytes(40);
  const guestNetwork = networkID(ed25519.getPublicKey(seed), domain);
  const seq = BigInt(Date.now());
  const sign = (fields: MessageInitShape<typeof RecordPayloadSchema>) =>
    envelope(
      `${domain} roster v1`,
      guestNetwork,
      seed,
      toBinary(RecordPayloadSchema, create(RecordPayloadSchema, { seq, ...fields })),
    );
  const roster = Roster.open(
    guestNetwork,
    [
      sign({
        kind: RecordKind.OWNER_ADD,
        subjectSigningKey: ed25519.getPublicKey(seed),
        subjectNoiseKey: bytes(41),
        nodeId: bytes(42, 16),
        name: "Synthetic guest owner",
      }),
      sign({
        kind: RecordKind.MEMBER,
        subjectNoiseKey: keypair.publicKey,
        expiresMs: seq + 600000n,
        name: "Synthetic browser",
      }),
      sign({ kind: RecordKind.NETWORK, name: "Synthetic guest network" }),
    ],
    Date.now(),
    domain,
  );
  const nameRecords = roster.nameProof(keypair.publicKey, MAX_NAME_RECORDS);
  expect(nameRecords).toHaveLength(1);
  const conn = await dialGuest(peer.domainURL, {
    app: "interop",
    domain,
    network,
    keypair,
    remote: fromHex(peer.domainKey),
    guestNetwork,
    roster,
  });
  try {
    const share = await conn.acceptInvite(
      fromHex(peer.domainInvite),
      fromHex(peer.domainInviteSeed),
      {
        nameRecords,
      },
    );
    const token = verifyToken(share, network, Date.now(), domain);
    expect(new TextDecoder().decode(token.grant)).toBe("named:Synthetic guest network");
  } finally {
    conn.close();
  }
});
