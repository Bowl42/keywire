import { create, type MessageInitShape, toBinary } from "@bufbuild/protobuf";
import { ed25519 } from "@noble/curves/ed25519.js";
import { concatBytes } from "@noble/hashes/utils.js";
import { TokenKind, TokenPayloadSchema, TokenSchema } from "../gen/keywire/v1/guest_pb.ts";
import { RecordKind, RecordPayloadSchema } from "../gen/keywire/v1/roster_pb.ts";
import { keypairFromPrivate } from "../noise/testutil.ts";
import { networkID } from "../roster/envelope.ts";
import { Roster } from "../roster/state.ts";
import { TEST_APP } from "../test-app.ts";

export const now = 1900000000000;
export const bytes = (n: number, length = 32) => new Uint8Array(length).fill(n);

export function envelope(
  domain: string,
  network: Uint8Array,
  seed: Uint8Array,
  payload: Uint8Array,
) {
  const message = concatBytes(
    new TextEncoder().encode(`${domain}\x00`),
    Uint8Array.of(1),
    network,
    payload,
  );
  return concatBytes(
    Uint8Array.of(1),
    ed25519.getPublicKey(seed),
    ed25519.sign(message, seed),
    payload,
  );
}

export function record(
  network: Uint8Array,
  seed: Uint8Array,
  fields: MessageInitShape<typeof RecordPayloadSchema>,
) {
  return envelope(
    "keywire roster v1",
    network,
    seed,
    toBinary(
      RecordPayloadSchema,
      create(RecordPayloadSchema, { seq: BigInt(now - 1000), ...fields }),
    ),
  );
}

export async function fixture() {
  const signer = bytes(1);
  const guestSigner = bytes(2);
  const remote = await keypairFromPrivate(bytes(3));
  const keypair = await keypairFromPrivate(bytes(4));
  const guestOwner = await keypairFromPrivate(bytes(5));
  const network = networkID(ed25519.getPublicKey(signer)).slice();
  const guestNetwork = networkID(ed25519.getPublicKey(guestSigner)).slice();
  const nodeId = bytes(6, 16);
  const genesis = record(network, signer, {
    kind: RecordKind.OWNER_ADD,
    subjectSigningKey: ed25519.getPublicKey(signer),
    subjectNoiseKey: remote.publicKey,
    nodeId,
    name: "Synthetic Node",
  });
  const guestGenesis = record(guestNetwork, guestSigner, {
    kind: RecordKind.OWNER_ADD,
    subjectSigningKey: ed25519.getPublicKey(guestSigner),
    subjectNoiseKey: guestOwner.publicKey,
    nodeId: bytes(7, 16),
    name: "Synthetic guest owner",
  });
  const member = record(guestNetwork, guestSigner, {
    kind: RecordKind.MEMBER,
    subjectNoiseKey: keypair.publicKey,
    expiresMs: BigInt(now + 60000),
    name: "Synthetic browser",
  });
  const roster = Roster.open(guestNetwork, [guestGenesis, member], now);
  const inviteSeed = bytes(8);
  const fields = { nodeId, shareId: bytes(9, 16), grant: bytes(10, 4) };
  function token(
    kind: TokenKind,
    extra: MessageInitShape<typeof TokenPayloadSchema> = {},
    chain = [genesis],
  ) {
    const payload = toBinary(
      TokenPayloadSchema,
      create(TokenPayloadSchema, {
        ...fields,
        kind,
        ...(kind === TokenKind.INVITE
          ? { inviteKey: ed25519.getPublicKey(inviteSeed), expiresMs: BigInt(now + 60000) }
          : { grantee: guestNetwork }),
        ...extra,
      }),
    );
    return rawToken(payload, chain);
  }
  function rawToken(payload: Uint8Array, chain = [genesis]) {
    return toBinary(
      TokenSchema,
      create(TokenSchema, {
        envelope: envelope("keywire token v1", network, signer, payload),
        chain,
      }),
    );
  }
  return {
    opts: { app: TEST_APP, network, guestNetwork, keypair, remote: remote.publicKey, roster },
    network,
    guestNetwork,
    keypair,
    remote,
    signer,
    guestSigner,
    guestOwner,
    genesis,
    guestGenesis,
    member,
    inviteSeed,
    nodeId,
    token,
    rawToken,
  };
}
