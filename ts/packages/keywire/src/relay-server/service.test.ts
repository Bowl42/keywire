import { fromBinary, toBinary } from "@bufbuild/protobuf";
import { bytesToHex } from "@noble/hashes/utils.js";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { type Conn, openServiceStream } from "../conn.ts";
import { TokenKind } from "../gen/keywire/v1/guest_pb.ts";
import { RelayHelloSchema } from "../gen/keywire/v1/relay_pb.ts";
import { guestRelayHello } from "../guest/relay-hello.ts";
import { guestHello } from "../guest.ts";
import { CODE_REFUSED } from "../mux/frame.ts";
import type { Stream } from "../mux/stream.ts";
import { generateKeypair } from "../noise/crypto.ts";
import { Relay } from "./relay.ts";
import {
  DISCOVERY_SERVICE,
  type RelayRequest,
  type RelayService,
  type RelaySession,
} from "./service.ts";
import { type Cleanup, helloOf, nodeAt, now, session, testRelay, world } from "./test-relay.ts";

const cleanup: Cleanup = [];
beforeEach(() => vi.spyOn(Date, "now").mockReturnValue(now));
afterEach(() => {
  for (const c of cleanup.splice(0).reverse()) c.close();
  vi.restoreAllMocks();
});

// Fake records what a Relay tells a RelayService, answering each stream
// "ok".
class Fake implements RelayService {
  registered_: RelaySession[] = [];
  ended_: RelaySession[] = [];
  served: RelaySession[] = [];

  registered(s: RelaySession): void {
    this.registered_.push(s);
  }
  ended(s: RelaySession): void {
    this.ended_.push(s);
  }
  serve(s: RelaySession, st: Stream): void {
    this.served.push(s);
    void st
      .write(new TextEncoder().encode("ok"))
      .then(() => st.close())
      .catch(() => {});
  }
}

// open opens service 6 on conn and tells what came back: the bytes, or the
// reset code.
async function open(conn: Conn): Promise<string | number> {
  const st = openServiceStream(conn, DISCOVERY_SERVICE);
  try {
    await st.write(Uint8Array.of(0));
    let got = "";
    for (let c = await st.read(); c; c = await st.read()) got += new TextDecoder().decode(c);
    return got;
  } catch (e) {
    return (e as { code?: number }).code ?? -1;
  }
}

const direct = (remoteAddress: string): RelayRequest => ({
  remoteAddress,
  headers: new Headers(),
});

test("a Relay without services refuses service 6 as unserved, and keeps no registration", async () => {
  const w = await world();
  const { relay } = testRelay(cleanup, { keypair: await generateKeypair() });
  const { conn } = await nodeAt(relay, w.network, w.remote, w.nodeCredentials, cleanup);
  expect(await open(conn)).toBe(CODE_REFUSED);
  expect(relay.node(bytesToHex(w.network), bytesToHex(w.nodeId))?.registration).toBeUndefined();
});

test("only an owner registering its Node reaches a service, told of its start and end with its credentials", async () => {
  const w = await world();
  const fake = new Fake();
  const { relay } = testRelay(cleanup, {
    keypair: await generateKeypair(),
    services: new Map([[DISCOVERY_SERVICE, fake]]),
    clientAddr: (req) => req.remoteAddress,
  });
  const member = await session(
    relay,
    w.network,
    () => helloOf(w.memberCredentials),
    cleanup,
    w.client,
  );
  expect(member.admitted).toBe(true);
  expect(await open(member.conn)).toBe(CODE_REFUSED);
  const { conn } = await nodeAt(
    relay,
    w.network,
    w.remote,
    w.nodeCredentials,
    cleanup,
    undefined,
    undefined,
    direct("192.0.2.7"),
  );
  expect(await open(conn)).toBe("ok");
  expect(fake.registered_).toHaveLength(1);
  const s = fake.served[0]!;
  expect(s).toBe(fake.registered_[0]);
  expect(s.id).toMatch(/^[0-9a-f]{32}$/);
  expect(s.network).toEqual(w.network);
  expect(s.node).toEqual(w.nodeId);
  expect(s.key).toEqual(w.remote.publicKey);
  expect(s.name).toBe("Synthetic Node");
  expect(s.from).toBe("192.0.2.7");
  expect(s.since).toBe(now);
  const creds = s.credentials();
  expect(creds).toEqual(w.nodeCredentials);
  creds[0]![0]! ^= 1;
  expect(s.credentials()).toEqual(w.nodeCredentials);
  expect(fake.ended_).toEqual([]);
  conn.close();
  await vi.waitFor(() => expect(fake.ended_).toEqual([s]));
});

test("a replaced registration's end is told once, and the replacing one goes on", async () => {
  const w = await world();
  const fake = new Fake();
  const { relay } = testRelay(cleanup, {
    keypair: await generateKeypair(),
    services: new Map([[DISCOVERY_SERVICE, fake]]),
  });
  await nodeAt(relay, w.network, w.remote, w.nodeCredentials, cleanup);
  const { conn } = await nodeAt(relay, w.network, w.remote, w.nodeCredentials, cleanup);
  const [first, second] = fake.registered_ as [RelaySession, RelaySession];
  expect(second.id).not.toBe(first.id);
  await vi.waitFor(() => expect(fake.ended_).toEqual([first]));
  expect(first.from).toBe("");
  expect(await open(conn)).toBe("ok");
  expect(fake.served).toEqual([second]);
});

test("a guest's session is refused service 6 and reaches no service", async () => {
  const w = await world();
  const fake = new Fake();
  const { relay } = testRelay(cleanup, {
    keypair: await generateKeypair(),
    services: new Map([[DISCOVERY_SERVICE, fake]]),
  });
  await nodeAt(relay, w.network, w.remote, w.nodeCredentials, cleanup);
  const token = w.token(TokenKind.SHARE);
  const guest = await session(
    relay,
    w.network,
    (binding) =>
      toBinary(
        RelayHelloSchema,
        fromBinary(
          RelayHelloSchema,
          guestRelayHello(guestHello(w.opts), token, w.network, w.remote.publicKey, binding),
        ),
      ),
    cleanup,
    w.keypair,
  );
  expect(guest.admitted).toBe(true);
  expect(await open(guest.conn)).toBe(CODE_REFUSED);
  expect(fake.registered_).toHaveLength(1);
});

test("services are only those a Node opens to a relay, each a RelayService, and the map is copied", async () => {
  const keypair = await generateKeypair();
  const fake = new Fake();
  for (const services of [
    new Map([[2, fake]]),
    new Map([[16, fake]]),
    new Map([[0, fake]]),
    new Map([[DISCOVERY_SERVICE, undefined as unknown as RelayService]]),
    new Map([[DISCOVERY_SERVICE, {} as RelayService]]),
  ])
    expect(() => new Relay({ keypair, services }), String([...services.keys()])).toThrow();
  expect(() => new Relay({ keypair, clientAddr: "x" as never })).toThrow();
  const services = new Map([[DISCOVERY_SERVICE, fake]]);
  const w = await world();
  const { relay } = testRelay(cleanup, { keypair, services });
  services.delete(DISCOVERY_SERVICE);
  const { conn } = await nodeAt(relay, w.network, w.remote, w.nodeCredentials, cleanup);
  expect(await open(conn)).toBe("ok");
});

test("a services map larger than the services a Node opens is refused by its size, unread", async () => {
  let read = false;
  const services = {
    size: 1_000_000,
    *[Symbol.iterator]() {
      read = true;
      yield* [];
    },
  } as unknown as ReadonlyMap<number, RelayService>;
  const keypair = await generateKeypair();
  expect(() => new Relay({ keypair, services })).toThrow(/more relay services/);
  expect(read).toBe(false);
});

test("a dial's client address is what clientAddr resolves of its request, none without it", async () => {
  const w = await world();
  const seen: RelayRequest[] = [];
  const fake = new Fake();
  const { relay } = testRelay(cleanup, {
    keypair: await generateKeypair(),
    services: new Map([[DISCOVERY_SERVICE, fake]]),
    clientAddr: (req) => {
      seen.push(req);
      return req.headers.get("X-Test") ?? undefined;
    },
  });
  const req = { remoteAddress: "10.0.0.1", headers: new Headers({ "X-Test": "198.51.100.2" }) };
  await nodeAt(relay, w.network, w.remote, w.nodeCredentials, cleanup, undefined, undefined, req);
  expect(seen).toEqual([req]);
  expect(fake.registered_[0]!.from).toBe("198.51.100.2");
  // A dial without its request, or one clientAddr resolves nothing of,
  // has none.
  await nodeAt(relay, w.network, w.second, w.secondCredentials, cleanup);
  expect(fake.registered_[1]!.from).toBe("");
});
