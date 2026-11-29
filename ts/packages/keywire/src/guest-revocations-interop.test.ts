// Guest revocations against the Go revocation Node (interop/README.md):
// each run makes a guest Network of its own, so that runs in parallel
// share nothing at the Node.
import { create, type MessageInitShape, toBinary } from "@bufbuild/protobuf";
import { ed25519 } from "@noble/curves/ed25519.js";
import { afterEach, expect, inject, test } from "vitest";
import { openServiceStream } from "./conn.ts";
import { RecordKind, RecordPayloadSchema } from "./gen/keywire/v1/roster_pb.ts";
import { encodeRevocations, REVOCATION_SERVICE } from "./guest/revocations.ts";
import { envelope } from "./guest/test-fixture.ts";
import { dialGuest } from "./guest.ts";
import type { GuestConn } from "./guest-conn.ts";
import { generateKeypair, type Keypair } from "./index.ts";
import { CODE_REFUSED } from "./mux/frame.ts";
import { fromHex } from "./noise/testutil.ts";
import { networkID } from "./roster/envelope.ts";
import { Roster } from "./roster/state.ts";

const echo = inject("echo");
const cleanup: { close(): void }[] = [];
afterEach(() => {
  for (const c of cleanup.splice(0)) c.close();
});

// guestNetwork is a Network of random keys whose records the test signs.
function guestNetwork() {
  const genesis = ed25519.utils.randomSecretKey();
  const id = networkID(ed25519.getPublicKey(genesis));
  let seq = BigInt(Date.now());
  const sign = (by: Uint8Array, fields: MessageInitShape<typeof RecordPayloadSchema>) =>
    envelope(
      "keywire roster v1",
      id,
      by,
      toBinary(RecordPayloadSchema, create(RecordPayloadSchema, { seq: seq++, ...fields })),
    );
  const ownerAdd = (by: Uint8Array, owner: Uint8Array) =>
    sign(by, {
      kind: RecordKind.OWNER_ADD,
      subjectSigningKey: ed25519.getPublicKey(owner),
      subjectNoiseKey: ed25519.getPublicKey(ed25519.utils.randomSecretKey()),
      nodeId: ed25519.utils.randomSecretKey().subarray(0, 16),
      name: "Synthetic owner",
    });
  const member = (by: Uint8Array, key: Keypair) =>
    sign(by, {
      kind: RecordKind.MEMBER,
      subjectNoiseKey: key.publicKey,
      expiresMs: BigInt(Date.now() + 600000),
      name: "Synthetic device",
    });
  const records = [ownerAdd(genesis, genesis)];
  return { id, genesis, records, sign, ownerAdd, member };
}

async function dial(
  n: ReturnType<typeof guestNetwork>,
  key: Keypair,
  roster: Roster,
  share?: Uint8Array,
): Promise<GuestConn> {
  const conn = await dialGuest(echo.revocationURL, {
    app: "interop",
    network: fromHex(echo.revocationNetwork),
    keypair: key,
    remote: fromHex(echo.revocationKey),
    guestNetwork: n.id,
    roster,
    ...(share && { share }),
  });
  cleanup.push(conn);
  return conn;
}

// shareFor redeems the revocation Node's invite for a share of n.
async function shareFor(n: ReturnType<typeof guestNetwork>, key: Keypair, roster: Roster) {
  const conn = await dial(n, key, roster);
  const share = await conn.acceptInvite(
    fromHex(echo.revocationInvite),
    fromHex(echo.revocationInviteSeed),
  );
  conn.close();
  return share;
}

async function closedWithin(conn: GuestConn, ms: number): Promise<boolean> {
  return Promise.race([
    conn.closed.then(() => true),
    new Promise<boolean>((r) => setTimeout(() => r(false), ms)),
  ]);
}

function frame(records: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const body = encodeRevocations(records);
  const out = new Uint8Array(4 + body.length);
  new DataView(out.buffer).setUint32(0, body.length);
  out.set(body, 4);
  return out;
}

test("a Go Node closes a revoked TS guest once another device of its Network pushes", async () => {
  const n = guestNetwork();
  const [a, b] = [await generateKeypair(), await generateKeypair()];
  const records = [...n.records, n.member(n.genesis, a), n.member(n.genesis, b)];
  const rosterA = Roster.open(n.id, records, Date.now());
  const rosterB = Roster.open(n.id, records, Date.now());
  const share = await shareFor(n, a, rosterA);
  const connA = await dial(n, a, rosterA, share);
  await dial(n, b, rosterB, share);
  rosterB.apply(
    [n.sign(n.genesis, { kind: RecordKind.REVOKE, subjectNoiseKey: a.publicKey })],
    Date.now(),
  );
  expect(await closedWithin(connA, 5000)).toBe(true);
  await expect(dial(n, a, rosterA, share)).rejects.toThrow();
});

test("a Go Node refuses a TS guest whose owner its Network removed", async () => {
  const n = guestNetwork();
  const second = ed25519.utils.randomSecretKey();
  const [b, c] = [await generateKeypair(), await generateKeypair()];
  const records = [
    ...n.records,
    n.ownerAdd(n.genesis, second),
    n.member(n.genesis, b),
    n.member(second, c),
  ];
  const rosterB = Roster.open(n.id, records, Date.now());
  const rosterC = Roster.open(n.id, records, Date.now());
  const share = await shareFor(n, b, rosterB);
  const connC = await dial(n, c, rosterC, share);
  await dial(n, b, rosterB, share);
  rosterB.apply(
    [
      n.sign(n.genesis, {
        kind: RecordKind.OWNER_REMOVE,
        subjectSigningKey: ed25519.getPublicKey(second),
      }),
    ],
    Date.now(),
  );
  expect(await closedWithin(connC, 5000)).toBe(true);
  await expect(dial(n, c, rosterC, share)).rejects.toThrow();
});

test("a Go Node refuses a TS push whole for one bad record", async () => {
  const n = guestNetwork();
  const [b, d] = [await generateKeypair(), await generateKeypair()];
  const records = [...n.records, n.member(n.genesis, b), n.member(n.genesis, d)];
  const rosterB = Roster.open(n.id, records, Date.now());
  const rosterD = Roster.open(n.id, records, Date.now());
  const share = await shareFor(n, b, rosterB);
  const connB = await dial(n, b, rosterB, share);
  const connD = await dial(n, d, rosterD, share);
  const revokeD = n.sign(n.genesis, { kind: RecordKind.REVOKE, subjectNoiseKey: d.publicKey });
  const flipped = n.sign(n.genesis, {
    kind: RecordKind.REVOKE,
    subjectNoiseKey: new Uint8Array(32).fill(9),
  });
  flipped[flipped.length - 1]! ^= 1;
  const st = openServiceStream(connB, REVOCATION_SERVICE);
  await st.write(frame([revokeD, flipped]));
  await st.closeWrite();
  await expect(st.read()).rejects.toMatchObject({ code: CODE_REFUSED, remote: true });
  // Nothing of it took effect: the device it would revoke stays.
  expect(await closedWithin(connD, 1500)).toBe(false);
  const good = openServiceStream(connB, REVOCATION_SERVICE);
  await good.write(frame([revokeD]));
  await good.closeWrite();
  expect(await good.read()).toBeNull();
  expect(await closedWithin(connD, 5000)).toBe(true);
});
