import { create, type MessageInitShape, toBinary } from "@bufbuild/protobuf";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { openServiceStream } from "../conn.ts";
import { ForwardStatus } from "../gen/keywire/v1/forward_pb.ts";
import { GuestHelloSchema, TokenSchema } from "../gen/keywire/v1/guest_pb.ts";
import { RelayHelloSchema } from "../gen/keywire/v1/relay_pb.ts";
import { CODE_REFUSED } from "../mux/frame.ts";
import { type Bytes, generateKeypair } from "../noise/crypto.ts";
import { pairRelay } from "../pair-relay.ts";
import { TEST_APP } from "../test-app.ts";
import {
  bytes,
  type Cleanup,
  forward,
  nodeAt,
  now,
  openAt,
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

function pairHello(fields: MessageInitShape<typeof RelayHelloSchema>) {
  return () => toBinary(RelayHelloSchema, create(RelayHelloSchema, fields));
}

async function setup(limits = {}) {
  const w = await world();
  const { relay } = testRelay(cleanup, { keypair: await generateKeypair(), ...limits });
  const node = await nodeAt(relay, w.network, w.remote, w.nodeCredentials, cleanup);
  const pairer = (fields: MessageInitShape<typeof RelayHelloSchema>, network = w.network) =>
    session(relay, network, pairHello(fields), cleanup);
  return { w, relay, node, pairer };
}

test("a device outside the Network reaches only the pairing of the Node it names, once at a time", async () => {
  const { w, relay, node, pairer } = await setup();
  await nodeAt(relay, w.network, w.second, w.secondCredentials, cleanup);
  const p = await pairer({ pairNode: w.nodeId });
  expect(p.admitted).toBe(true);
  expect((await forward(p.conn, w.secondNode)).status).toBe(ForwardStatus.REFUSED);
  expect((await forward(p.conn, w.nodeId)).status).toBe(ForwardStatus.OK);
  expect((await forward(p.conn, w.nodeId)).status).toBe(ForwardStatus.BUSY);
  await expect(openServiceStream(p.conn, 0).read()).rejects.toMatchObject({ code: CODE_REFUSED });
  await vi.waitFor(() => expect(node.opened).toEqual([4]));

  // pairRelay itself, with an invite's secret, then knocking.
  openAt(relay, cleanup);
  const opts = {
    app: TEST_APP,
    network: w.network,
    keypair: w.client,
    remote: w.remote.publicKey,
    name: "Phone",
  };
  await expect(
    pairRelay("wss://relay.test/", w.nodeId, { ...opts, secret: bytes(7) }),
  ).rejects.toThrow();
  await expect(pairRelay("wss://relay.test/", w.nodeId, opts)).rejects.toThrow();
  expect(node.opened).toEqual([4, 4, 5]);
});

test("refuses a pairer whose hello asks for more than one registered Node's pairing", async () => {
  const { w, pairer } = await setup();
  const cases: [string, MessageInitShape<typeof RelayHelloSchema>, Bytes?][] = [
    ["unregistered Node", { pairNode: w.secondNode }],
    ["another Network", { pairNode: w.nodeId }, w.guestNetwork],
    ["short Node id", { pairNode: w.nodeId.subarray(0, 8) }],
    ["records", { pairNode: w.nodeId, records: [w.genesis] }],
    ["guest", { pairNode: w.nodeId, guest: create(GuestHelloSchema) }],
    ["invite", { pairNode: w.nodeId, invite: create(TokenSchema) }],
    ["signature", { pairNode: w.nodeId, inviteSignature: Uint8Array.of(1) }],
  ];
  for (const [name, fields, network] of cases)
    expect((await pairer(fields, network)).admitted, name).toBe(false);
});

// The relay asks nothing of where a knocker is: the Node decides.
test("takes a knock on a registered Node from anywhere", async () => {
  const { w, node, pairer } = await setup();
  const knocker = await pairer({ pairNode: w.nodeId, knock: true });
  expect(knocker.admitted).toBe(true);
  expect((await forward(knocker.conn, w.nodeId)).status).toBe(ForwardStatus.OK);
  await vi.waitFor(() => expect(node.opened).toEqual([5]));
  expect((await pairer({ pairNode: w.secondNode, knock: true })).admitted).toBe(false);
});

test("bounds pairers per Node, in all, per minute and in time", async () => {
  for (const [limits, second] of [
    [{ pairSessionsPerNode: 1 }, "same Node"],
    [{ pairSessions: 1 }, "any Node"],
  ] as const) {
    const { w, relay, pairer } = await setup(limits);
    await nodeAt(relay, w.network, w.second, w.secondCredentials, cleanup);
    expect((await pairer({ pairNode: w.nodeId })).admitted).toBe(true);
    expect((await pairer({ pairNode: w.nodeId })).admitted).toBe(false);
    expect((await pairer({ pairNode: w.secondNode })).admitted, second).toBe(
      second === "same Node",
    );
  }

  // The lifetime is real time: it must outlast admission (a ping answered)
  // on a slow runner.
  const { w, pairer } = await setup({ pairsPerNodeMinute: 2, pairLifetimeMs: 500 });
  for (let i = 0; i < 2; i++) {
    const p = await pairer({ pairNode: w.nodeId });
    expect(p.admitted).toBe(true);
    // The pairer's session ends with its lifetime.
    await p.served;
  }
  expect((await pairer({ pairNode: w.nodeId })).admitted).toBe(false);
});

test("serves a Node only forwards, refusing every other service", async () => {
  const { node } = await setup();
  for (const service of [0, 1, 3, 4, 5, 6]) {
    const st = openServiceStream(node.conn, service);
    await st.write(Uint8Array.of(1));
    await expect(st.read(), `service ${service}`).rejects.toMatchObject({ code: CODE_REFUSED });
  }
});
