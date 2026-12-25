import { create, toBinary } from "@bufbuild/protobuf";
import { ed25519 } from "@noble/curves/ed25519.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { relayPrologue } from "../conn.ts";
import { dialViaRelay } from "../forward.ts";
import { ForwardStatus } from "../gen/keywire/v1/forward_pb.ts";
import { RelayHelloSchema } from "../gen/keywire/v1/relay_pb.ts";
import { RecordKind } from "../gen/keywire/v1/roster_pb.ts";
import { record } from "../guest/test-fixture.ts";
import type { Stream } from "../mux/stream.ts";
import { concat, generateKeypair, type Keypair } from "../noise/crypto.ts";
import { Handshake } from "../noise/handshake.ts";
import { dialRelay, dialRelayPath } from "../relay.ts";
import { TEST_APP } from "../test-app.ts";
import { DISCOVERY_SERVICE } from "./service.ts";
import {
  bytes,
  type Cleanup,
  dialAt,
  forward,
  helloOf,
  nodeAt,
  now,
  openAt,
  serviceAt,
  session,
  testRelay,
  world,
} from "./test-relay.ts";

const cleanup: Cleanup = [];
beforeEach(() => vi.spyOn(Date, "now").mockReturnValue(now));
afterEach(() => {
  for (const c of cleanup.splice(0).reverse()) c.close();
  vi.restoreAllMocks();
});

test("carries an end-to-end connection from a member to its Node, encrypted", async () => {
  const w = await world();
  const { relay } = testRelay(cleanup, { keypair: await generateKeypair() });
  await nodeAt(relay, w.network, w.remote, w.nodeCredentials, cleanup);
  openAt(relay, cleanup);
  const via = await dialRelay("wss://relay.test/", {
    network: w.network,
    keypair: w.client,
    credentials: w.memberCredentials,
  });
  cleanup.push(via);
  const conn = await dialViaRelay(via, w.nodeId, {
    app: TEST_APP,
    network: w.network,
    keypair: w.client,
    remote: w.remote.publicKey,
  });
  cleanup.push(conn);
  const st = conn.openStream();
  const marker = new TextEncoder().encode("synthetic relay plaintext marker");
  await st.write(marker);
  expect(await st.read()).toEqual(marker);
});

test("lets in no one its records do not admit, and replies to none of them", async () => {
  const w = await world();
  const { relay } = testRelay(cleanup, { keypair: await generateKeypair() });
  const expired = record(w.network, w.signer, {
    kind: RecordKind.MEMBER,
    subjectNoiseKey: w.client.publicKey,
    expiresMs: BigInt(now - 1),
    name: "Synthetic expired",
  });
  const cases: [string, Uint8Array<ArrayBuffer>][] = [
    ["unknown key", helloOf([w.genesis])],
    ["expired member", helloOf([w.genesis, expired])],
    ["too many records", helloOf(Array(17).fill(w.genesis))],
    ["malformed", Uint8Array.of(0xff)],
    [
      "member records with a knock",
      toBinary(
        RelayHelloSchema,
        create(RelayHelloSchema, { records: w.memberCredentials, knock: true }),
      ),
    ],
    [
      "invite without guest",
      toBinary(RelayHelloSchema, create(RelayHelloSchema, { inviteSignature: bytes(1, 64) })),
    ],
  ];
  for (const [name, hello] of cases) {
    const s = await session(relay, w.network, () => hello, cleanup, w.client);
    expect(s.admitted, name).toBe(false);
    await s.served;
  }
  expect(relay.sessions).toBe(0);
});

test("refuses dials naming no Network, another one, or one it does not serve", async () => {
  const w = await world();
  const keypair = await generateKeypair();
  const { relay } = testRelay(cleanup, { keypair, networks: [w.network] });
  expect(relay.admit("/relay/")).toMatchObject({ ok: false, status: 400 });
  expect(relay.admit(`/${"00".repeat(32)}`)).toMatchObject({ ok: false, status: 403 });
  // The first message names another Network than the URL.
  const { path, served } = await dialAt(relay, w.network, cleanup);
  const hs = await Handshake.create({
    pattern: "XX",
    initiator: true,
    prologue: relayPrologue(w.guestNetwork, 4),
    static: w.client,
  });
  path.send(concat(Uint8Array.of(1, 4), w.guestNetwork, await hs.writeMessage(new Uint8Array(0))));
  await expect(path.read()).rejects.toThrow();
  await served;
});

test("sends an empty welcome, and starts only with valid limits", async () => {
  const w = await world();
  const keypair = await generateKeypair();
  const { relay } = testRelay(cleanup, { keypair });
  const { path } = await dialAt(relay, w.network, cleanup);
  const hs = await Handshake.create({
    pattern: "XX",
    initiator: true,
    prologue: relayPrologue(w.network, 4),
    static: w.client,
  });
  path.send(concat(Uint8Array.of(1, 4), w.network, await hs.writeMessage(new Uint8Array(0))));
  expect(await hs.readMessage(await path.read())).toEqual(new Uint8Array(0));
  expect(hs.remoteStatic).toEqual(keypair.publicKey);
  expect(() => testRelay(cleanup, { keypair, sessions: -1 })).toThrow("relay limits");
});

test("keeps Networks apart and registers only owners naming a Node", async () => {
  const w = await world();
  const { relay } = testRelay(cleanup, { keypair: await generateKeypair() });
  await nodeAt(relay, w.network, w.remote, w.nodeCredentials, cleanup);
  // An owner of another Network with the same Node id.
  const other = record(w.guestNetwork, w.guestSigner, {
    kind: RecordKind.OWNER_ADD,
    subjectSigningKey: ed25519.getPublicKey(w.guestSigner),
    subjectNoiseKey: w.guestOwner.publicKey,
    nodeId: w.nodeId,
    name: "Synthetic other Node",
  });
  const elsewhere = await nodeAt(relay, w.guestNetwork, w.guestOwner, [other], cleanup);
  const member = await session(
    relay,
    w.network,
    () => helloOf(w.memberCredentials),
    cleanup,
    w.client,
  );
  expect(member.admitted).toBe(true);
  expect((await forward(member.conn, w.secondNode)).status).toBe(ForwardStatus.UNREACHABLE);
  const { status } = await forward(member.conn, w.nodeId);
  expect(status).toBe(ForwardStatus.OK);
  expect(elsewhere.opened).toEqual([]);
});

test("answers busy past the forwards of a session or a Node", async () => {
  const w = await world();
  const keypair = await generateKeypair();
  for (const limits of [{ forwardsPerSession: 1 }, { forwardsPerNode: 1 }]) {
    const { relay } = testRelay(cleanup, { keypair, ...limits });
    await nodeAt(relay, w.network, w.remote, w.nodeCredentials, cleanup);
    const first = await session(
      relay,
      w.network,
      () => helloOf(w.memberCredentials),
      cleanup,
      w.client,
    );
    expect((await forward(first.conn, w.nodeId)).status).toBe(ForwardStatus.OK);
    const second = limits.forwardsPerNode
      ? await session(relay, w.network, () => helloOf(w.secondCredentials), cleanup, w.second)
      : first;
    expect((await forward(second.conn, w.nodeId)).status).toBe(ForwardStatus.BUSY);
  }
});

test("a Node registered again replaces its session, telling the old one why", async () => {
  const w = await world();
  const { relay } = testRelay(cleanup, {
    keypair: await generateKeypair(),
    sessions: 2,
    sessionsPerNetwork: 2,
  });
  const replaced = vi.fn();
  const first = await dialAt(relay, w.network, cleanup, (p) =>
    Object.assign(p, { closeReplaced: replaced }),
  );
  const old = await dialRelayPath(first.path, { network: w.network, keypair: w.remote }, () =>
    helloOf(w.nodeCredentials),
  );
  cleanup.push(old);
  await old.probe(2_000);
  const next = await nodeAt(relay, w.network, w.remote, w.nodeCredentials, cleanup);
  await first.served;
  expect(replaced).toHaveBeenCalledOnce();
  await old.closed;
  // The old session's end leaves the new registration in place.
  const member = await session(
    relay,
    w.network,
    () => helloOf(w.memberCredentials),
    cleanup,
    w.client,
  );
  expect((await forward(member.conn, w.nodeId)).status).toBe(ForwardStatus.OK);
  await vi.waitFor(() => expect(next.opened).toEqual([3]));
});

test("only the Node's own key, or the key a later owner-add of its owner gave it, takes over its registration", async () => {
  const w = await world();
  const { relay } = testRelay(cleanup, { keypair: await generateKeypair() });
  const node = bytesToHex(w.secondNode);
  const network = bytesToHex(w.network);
  const registered = () => relay.node(network, node)?.peer.key;
  await nodeAt(relay, w.network, w.second, w.secondCredentials, cleanup);
  expect(registered()).toEqual(w.second.publicKey);
  // Another owner, by records of its own, claiming the same Node.
  const other = await generateKeypair();
  const otherAdd = record(w.network, w.signer, {
    kind: RecordKind.OWNER_ADD,
    subjectSigningKey: ed25519.getPublicKey(bytes(21)),
    subjectNoiseKey: other.publicKey,
    nodeId: w.secondNode,
    name: "Synthetic other Node",
  });
  const refused = await session(
    relay,
    w.network,
    () => helloOf([w.genesis, otherAdd]),
    cleanup,
    other,
  );
  expect(refused.admitted).toBe(false);
  expect(registered()).toEqual(w.second.publicKey);
  // The owner's Noise key rotated by a later owner-add: it takes over.
  const rotated = await generateKeypair();
  const rotatedAdd = record(w.network, w.signer, {
    kind: RecordKind.OWNER_ADD,
    seq: BigInt(now),
    subjectSigningKey: ed25519.getPublicKey(w.secondSeed),
    subjectNoiseKey: rotated.publicKey,
    nodeId: w.secondNode,
    name: "Synthetic second Node",
  });
  await nodeAt(relay, w.network, rotated, [w.genesis, rotatedAdd], cleanup);
  expect(registered()).toEqual(rotated.publicKey);
  // The replaced key, with the records it had, is refused.
  const stale = await session(
    relay,
    w.network,
    () => helloOf(w.secondCredentials),
    cleanup,
    w.second,
  );
  expect(stale.admitted).toBe(false);
  expect(registered()).toEqual(rotated.publicKey);
});

test("a service registers as one: never in an owner's place, giving way to one, and without the relay's services", async () => {
  const w = await world();
  const registered = vi.fn();
  const services = new Map([
    [
      DISCOVERY_SERVICE,
      { registered, ended: vi.fn(), serve: (_: unknown, st: Stream) => st.reset(0) },
    ],
  ]);
  const { relay } = testRelay(cleanup, { keypair: await generateKeypair(), services });
  const holder = () => relay.node(bytesToHex(w.network), bytesToHex(w.secondNode))?.peer;
  const seed = bytes(31);
  const files = await generateKeypair();
  const credentials = serviceAt(w, seed, files, w.secondNode);
  const node = await nodeAt(relay, w.network, files, credentials, cleanup);
  expect(holder()).toMatchObject({ role: "service", key: files.publicKey });
  expect(registered).not.toHaveBeenCalled();
  const member = await session(
    relay,
    w.network,
    () => helloOf(w.memberCredentials),
    cleanup,
    w.client,
  );
  expect((await forward(member.conn, w.secondNode)).status).toBe(ForwardStatus.OK);
  await vi.waitFor(() => expect(node.opened).toEqual([3]));

  const enter = async (keypair: Keypair, records: Uint8Array[]) =>
    (await session(relay, w.network, () => helloOf(records), cleanup, keypair)).admitted;
  // Another service claiming the same Node is refused.
  const other = await generateKeypair();
  expect(await enter(other, serviceAt(w, bytes(32), other, w.secondNode))).toBe(false);
  // The service's own later key takes over, and the replaced one is refused.
  const rotated = await generateKeypair();
  const later = serviceAt(w, seed, rotated, w.secondNode, { seq: BigInt(now) });
  expect(await enter(rotated, later)).toBe(true);
  expect(await enter(files, credentials)).toBe(false);
  expect(holder()?.key).toEqual(rotated.publicKey);
  // The owner whose Node it is takes it, and no service takes it back.
  expect(await enter(w.second, w.secondCredentials)).toBe(true);
  expect(holder()).toMatchObject({ role: "owner", key: w.second.publicKey });
  expect(registered).toHaveBeenCalledOnce();
  expect(await enter(rotated, later)).toBe(false);
  // Not even by the owner's own key, with a service's record of it.
  expect(await enter(w.second, serviceAt(w, seed, w.second, w.secondNode))).toBe(false);
  expect(holder()?.role).toBe("owner");
});

test("a service is let in until its record expires, without grace", async () => {
  const w = await world();
  const { relay } = testRelay(cleanup, { keypair: await generateKeypair() });
  const files = await generateKeypair();
  const at = (expiresMs: number) =>
    serviceAt(w, bytes(31), files, w.secondNode, { expiresMs: BigInt(expiresMs) });
  const lapsed = await session(relay, w.network, () => helloOf(at(now)), cleanup, files);
  expect(lapsed.admitted).toBe(false);
  // The clock stands still, so the session's end comes 50 ms from now.
  const brief = await session(relay, w.network, () => helloOf(at(now + 50)), cleanup, files);
  await brief.served;
  await brief.conn.closed;
  expect(relay.sessions).toBe(0);
});

test("bounds sessions, pending handshakes and their time, and ends sessions at their lifetime", async () => {
  const w = await world();
  const keypair = await generateKeypair();
  for (const limits of [{ sessions: 1 }, { sessionsPerNetwork: 1 }]) {
    const { relay } = testRelay(cleanup, { keypair, ...limits });
    await nodeAt(relay, w.network, w.remote, w.nodeCredentials, cleanup);
    const s = await session(
      relay,
      w.network,
      () => helloOf(w.memberCredentials),
      cleanup,
      w.client,
    );
    expect(s.admitted).toBe(false);
  }

  const { relay } = testRelay(cleanup, {
    keypair,
    pendingHandshakes: 1,
    handshakeTimeoutMs: 50,
  });
  const silent = await dialAt(relay, w.network, cleanup);
  expect(relay.admit(`/${"00".repeat(32)}`)).toMatchObject({ ok: false, status: 503 });
  await silent.served;
  await expect(silent.path.read()).rejects.toThrow();
  // The session is let in and then ended, with nothing asked of it: its
  // lifetime may run out before a ping is answered, so none is required.
  const events: string[] = [];
  const brief = testRelay(cleanup, {
    keypair,
    maxLifetimeMs: 50,
    log: (event) => events.push(event),
  }).relay;
  const s = await session(brief, w.network, () => helloOf(w.memberCredentials), cleanup, w.client);
  await s.served;
  await s.conn.closed;
  expect(events).toEqual(["relay connected"]);

  relay.close();
  expect(relay.admit(`/${"00".repeat(32)}`)).toMatchObject({ ok: false, status: 503 });
});

test("takes zero relay limits as their defaults and refuses others that are not counts", async () => {
  const keypair = await generateKeypair();
  expect(() => testRelay(cleanup, { keypair, sessions: 0 })).not.toThrow();
  for (const bad of [Number.NaN, -1, 1.5, Number.POSITIVE_INFINITY])
    expect(() => testRelay(cleanup, { keypair, sessions: bad }), String(bad)).toThrow(
      /relay limits/,
    );
});
