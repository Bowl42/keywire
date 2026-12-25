import { ed25519 } from "@noble/curves/ed25519.js";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { acceptPath, type Conn, dialPath } from "./conn.ts";
import { FramedStream } from "./framed-stream.ts";
import { RecordKind } from "./gen/keywire/v1/roster_pb.ts";
import { bytes, now, record } from "./guest/test-fixture.ts";
import { testPair } from "./mux/test-pair.ts";
import { type Bytes, generateKeypair, type Keypair } from "./noise/crypto.ts";
import { networkID } from "./roster/envelope.ts";
import { Roster } from "./roster/state.ts";
import { TEST_APP } from "./test-app.ts";

const opened: { close(): void }[] = [];
beforeEach(() => vi.useFakeTimers({ toFake: ["Date"], now }));
afterEach(() => {
  vi.useRealTimers();
  for (const c of opened.splice(0)) c.close();
});

const signer = bytes(1);
const network = networkID(ed25519.getPublicKey(signer)).slice();

async function setup() {
  const node = await generateKeypair();
  const member = await generateKeypair();
  const genesis = record(network, signer, {
    kind: RecordKind.OWNER_ADD,
    subjectSigningKey: ed25519.getPublicKey(signer),
    subjectNoiseKey: node.publicKey,
    nodeId: bytes(6, 16),
    name: "Node",
  });
  const grant = record(network, signer, {
    kind: RecordKind.MEMBER,
    subjectNoiseKey: member.publicKey,
    expiresMs: BigInt(now + 60_000),
    name: "Member",
  });
  return { node, member, genesis, grant };
}

// connect dials from dialer to acceptor over a framed mux stream.
async function connect(
  dialer: Keypair,
  acceptor: Keypair,
  roster: Roster,
  credentials: Uint8Array[] = [],
  remote?: Bytes,
): Promise<[Conn, Conn]> {
  const mux = testPair();
  opened.push(...mux);
  const stream = mux[0].openStream();
  const paths = [new FramedStream(stream), new FramedStream(await mux[1].acceptStream())];
  const dialed = dialPath(paths[0]!, {
    app: TEST_APP,
    network,
    keypair: dialer,
    remote: acceptor.publicKey,
    credentials,
  });
  const accepted = acceptPath(paths[1]!, {
    app: TEST_APP,
    network,
    keypair: acceptor,
    roster,
    ...(remote && { remote }),
  });
  dialed.catch(() => {});
  const [a, b] = await Promise.all([dialed, accepted]);
  opened.push(a, b);
  return [a, b];
}

test("takes a device the roster admits, and carries its streams", async () => {
  const { node, member, genesis, grant } = await setup();
  const roster = Roster.open(network, [genesis, grant], now);
  const [dialed, accepted] = await connect(node, member, roster);
  expect(accepted.peer).toEqual(node.publicKey);
  const incoming = accepted.acceptStream();
  await dialed.openStream().write(Uint8Array.of(7));
  expect(await (await incoming).read()).toEqual(Uint8Array.of(7));
});

test("admits a dialer by the credentials it brings", async () => {
  const { node, member, genesis, grant } = await setup();
  const roster = Roster.open(network, [genesis], now);
  await connect(member, node, roster, [grant]);
  expect(roster.admitted(member.publicKey, now)?.role).toBe("member");
});

test("refuses a service's replaced key that brings its old record, once the later one lapsed", async () => {
  const { node, member: old, genesis } = await setup();
  const later = await generateKeypair();
  const day = 24 * 60 * 60_000;
  const service = (keypair: Keypair, seq: number, days: number) =>
    record(network, signer, {
      kind: RecordKind.SERVICE,
      seq: BigInt(seq),
      subjectSigningKey: ed25519.getPublicKey(bytes(9)),
      subjectNoiseKey: keypair.publicKey,
      nodeId: bytes(8, 16),
      expiresMs: BigInt(seq + days * day),
      name: "Files",
      app: "example.files",
    });
  const first = service(old, now - 20 * day, 45);
  const second = service(later, now - 19 * day, 7);
  const roster = Roster.open(network, [genesis, second], now);
  await expect(connect(old, node, roster, [genesis, first])).rejects.toThrow(/not admitted/);
  expect(roster.services(now)).toEqual([]);
  // It is that later record that keeps it out.
  await connect(old, node, Roster.open(network, [genesis], now), [genesis, first]);
});

test("refuses a dialer the roster does not admit, and any key but the one expected", async () => {
  const { node, member, genesis, grant } = await setup();
  const roster = Roster.open(network, [genesis], now);
  await expect(connect(member, node, roster)).rejects.toThrow(/not admitted/);
  roster.apply([grant], now);
  await expect(connect(member, node, roster, [], node.publicKey)).rejects.toThrow(
    /unexpected static key/,
  );
});
