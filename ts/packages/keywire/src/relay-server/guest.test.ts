import { fromBinary, toBinary } from "@bufbuild/protobuf";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { openServiceStream } from "../conn.ts";
import { FramedStream } from "../framed-stream.ts";
import { ForwardStatus } from "../gen/keywire/v1/forward_pb.ts";
import { TokenKind } from "../gen/keywire/v1/guest_pb.ts";
import { RelayHelloSchema } from "../gen/keywire/v1/relay_pb.ts";
import { guestRelayHello } from "../guest/relay-hello.ts";
import { acceptGuest } from "../guest/test-path.ts";
import { guestHello } from "../guest.ts";
import { dialGuestRelay } from "../guest-relay.ts";
import { CODE_REFUSED } from "../mux/frame.ts";
import { generateKeypair } from "../noise/crypto.ts";
import { TEST_APP } from "../test-app.ts";
import { tokenWire } from "../token.ts";
import {
  type Cleanup,
  forward,
  helloOf,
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

type World = Awaited<ReturnType<typeof world>>;

// hello is a guest's relay hello for token, changed by edit.
function hello(w: World, kind: TokenKind, edit: (h: ReturnType<typeof decode>) => void = () => {}) {
  const token = w.token(kind);
  return (binding: Uint8Array) => {
    const h = decode(
      guestRelayHello(
        guestHello(w.opts),
        token,
        w.network,
        w.remote.publicKey,
        binding,
        kind === TokenKind.INVITE ? w.inviteSeed : undefined,
      ),
    );
    edit(h);
    return toBinary(RelayHelloSchema, h);
  };
}

function decode(b: Uint8Array) {
  return fromBinary(RelayHelloSchema, b);
}

test.each([TokenKind.SHARE, TokenKind.INVITE])(
  "a guest with token kind %i reaches its Node end to end",
  async (kind) => {
    const w = await world();
    const { relay } = testRelay(cleanup, { keypair: await generateKeypair() });
    const target = Promise.withResolvers<Awaited<ReturnType<typeof acceptGuest>>>();
    await nodeAt(relay, w.network, w.remote, w.nodeCredentials, cleanup, (st) => {
      const accepted = acceptGuest(new FramedStream(st), w, cleanup);
      accepted.then(target.resolve, target.reject);
      return accepted;
    });
    openAt(relay, cleanup);
    const conn = await dialGuestRelay("wss://relay.test/", {
      ...w.opts,
      token: w.token(kind),
      ...(kind === TokenKind.INVITE ? { inviteSeed: w.inviteSeed } : {}),
    });
    cleanup.push(conn);
    const node = await target.promise;
    if (kind === TokenKind.SHARE) {
      const st = conn.openStream();
      const received = node.conn.acceptStream();
      await st.write(Uint8Array.of(42));
      expect(await (await received).read()).toEqual(Uint8Array.of(42));
    } else {
      expect(node.hello.share).toBeUndefined();
    }
  },
);

test("refuses guest hellos that mix or misuse their authorization", async () => {
  const w = await world();
  const { relay } = testRelay(cleanup, { keypair: await generateKeypair() });
  const other = tokenWire(w.token(TokenKind.INVITE));
  const cases: [string, ReturnType<typeof hello>][] = [
    ["records beside guest", hello(w, TokenKind.SHARE, (h) => h.records.push(w.genesis))],
    ["share and invite", hello(w, TokenKind.SHARE, (h) => (h.invite = other))],
    ["bad signature", hello(w, TokenKind.INVITE, (h) => (h.inviteSignature[0]! ^= 1))],
    ["no token", hello(w, TokenKind.SHARE, (h) => (h.guest!.share = undefined))],
    [
      "signature with share",
      hello(w, TokenKind.SHARE, (h) => (h.inviteSignature = new Uint8Array(64))),
    ],
    ["the Network entered", hello(w, TokenKind.SHARE, (h) => (h.guest!.network = w.network))],
    ["knock beside guest", hello(w, TokenKind.SHARE, (h) => (h.knock = true))],
    [
      "another grantee",
      (b) => {
        const token = w.token(TokenKind.SHARE, { grantee: w.network });
        const h = decode(hello(w, TokenKind.SHARE)(b));
        h.guest!.share = tokenWire(token);
        return toBinary(RelayHelloSchema, h);
      },
    ],
    [
      "expired",
      (b) => {
        const token = w.token(TokenKind.SHARE, { expiresMs: BigInt(now) });
        const h = decode(hello(w, TokenKind.SHARE)(b));
        h.guest!.share = tokenWire(token);
        return toBinary(RelayHelloSchema, h);
      },
    ],
  ];
  for (const [name, build] of cases) {
    const s = await session(relay, w.network, build, cleanup, w.keypair);
    expect(s.admitted, name).toBe(false);
  }
  const s = await session(relay, w.network, hello(w, TokenKind.SHARE), cleanup, w.keypair);
  expect(s.admitted).toBe(true);
});

test("a guest forwards only to its token's Node and opens nothing else", async () => {
  const w = await world();
  const { relay } = testRelay(cleanup, { keypair: await generateKeypair() });
  const guest = await session(relay, w.network, hello(w, TokenKind.SHARE), cleanup, w.keypair);
  expect((await forward(guest.conn, w.nodeId)).status).toBe(ForwardStatus.UNREACHABLE);
  await nodeAt(relay, w.network, w.remote, w.nodeCredentials, cleanup);
  await nodeAt(relay, w.network, w.second, w.secondCredentials, cleanup);
  expect((await forward(guest.conn, w.secondNode)).status).toBe(ForwardStatus.REFUSED);
  expect((await forward(guest.conn, w.nodeId)).status).toBe(ForwardStatus.OK);
  for (const service of [0, 1, 3, 4, 5, 6]) {
    const st = openServiceStream(guest.conn, service);
    await expect(st.read(), `service ${service}`).rejects.toMatchObject({ code: CODE_REFUSED });
  }
});

test("bounds guests per grantee, per Network they reach and in all, apart from members and Nodes", async () => {
  const w = await world();
  const keypair = await generateKeypair();
  for (const limits of [
    { guestSessionsPerGrantee: 1 },
    { guestSessionsPerNetwork: 1 },
    { guestSessions: 1 },
  ]) {
    const { relay } = testRelay(cleanup, { keypair, ...limits });
    const share = hello(w, TokenKind.SHARE);
    expect((await session(relay, w.network, share, cleanup, w.keypair)).admitted).toBe(true);
    expect((await session(relay, w.network, share, cleanup, w.keypair)).admitted).toBe(false);
    const anonymous = await generateKeypair();
    const anonymousShare = (binding: Uint8Array) =>
      guestRelayHello(
        guestHello({
          app: TEST_APP,
          network: w.network,
          remote: w.remote.publicKey,
          keypair: anonymous,
          anonymous: true,
        }),
        w.token(TokenKind.SHARE, { anonymous: true, grantee: anonymous.publicKey }),
        w.network,
        w.remote.publicKey,
        binding,
        undefined,
        anonymous.publicKey,
      );
    // A guest of another grantee counts against the Network it reaches,
    // not against the first guest's grantee.
    const another = await session(relay, w.network, anonymousShare, cleanup, anonymous);
    expect(another.admitted).toBe(limits.guestSessionsPerGrantee === 1);
    const member = await session(
      relay,
      w.network,
      () => helloOf(w.memberCredentials),
      cleanup,
      w.client,
    );
    expect(member.admitted).toBe(true);
  }
  // Anonymous guests count together, whatever key each drew.
  const { relay } = testRelay(cleanup, { keypair, guestSessionsPerGrantee: 1 });
  const anonymously = async () => {
    const key = await generateKeypair();
    const share = (binding: Uint8Array) =>
      guestRelayHello(
        guestHello({
          app: TEST_APP,
          network: w.network,
          remote: w.remote.publicKey,
          keypair: key,
          anonymous: true,
        }),
        w.token(TokenKind.SHARE, { anonymous: true, grantee: key.publicKey }),
        w.network,
        w.remote.publicKey,
        binding,
        undefined,
        key.publicKey,
      );
    return (await session(relay, w.network, share, cleanup, key)).admitted;
  };
  expect(await anonymously()).toBe(true);
  expect(await anonymously()).toBe(false);
});

test("ends a guest's session when its token expires", async () => {
  const w = await world();
  const { relay } = testRelay(cleanup, { keypair: await generateKeypair() });
  const token = w.token(TokenKind.SHARE, { expiresMs: BigInt(now + 500) });
  const s = await session(
    relay,
    w.network,
    (binding) => guestRelayHello(guestHello(w.opts), token, w.network, w.remote.publicKey, binding),
    cleanup,
    w.keypair,
  );
  expect(s.admitted).toBe(true);
  await s.served;
  await s.conn.closed;
});
