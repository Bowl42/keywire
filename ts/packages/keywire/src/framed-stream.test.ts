import { fromBinary } from "@bufbuild/protobuf";
import { afterEach, expect, test, vi } from "vitest";
import {
  Conn,
  defaultLimits,
  dialPath,
  FEATURE_GENESIS_RETIRE,
  openServiceStream,
  prologue,
  registerService,
} from "./conn.ts";
import { FramedStream, MAX_WIRE_MESSAGE } from "./framed-stream.ts";
import { CredentialsSchema } from "./gen/keywire/v1/roster_pb.ts";
import type { MsgPath } from "./msg-path.ts";
import { MAX_CONN_WINDOW } from "./mux/frame.ts";
import type { Session } from "./mux/session.ts";
import type { Stream } from "./mux/stream.ts";
import { testPair } from "./mux/test-pair.ts";
import { type Bytes, concat, generateKeypair, type Keypair } from "./noise/crypto.ts";
import { Handshake } from "./noise/handshake.ts";
import { TEST_APP } from "./test-app.ts";

const opened: { close(): void }[] = [];
afterEach(() => {
  for (const p of opened.splice(0)) p.close();
});

function frame(message: Bytes): Bytes {
  const bytes = new Uint8Array(4 + message.length);
  new DataView(bytes.buffer).setUint32(0, message.length);
  bytes.set(message, 4);
  return bytes;
}

function input(chunks: Bytes[]) {
  const stream = {
    read: vi.fn(async () => chunks.shift() ?? null),
    write: vi.fn(async (_bytes: Bytes) => {}),
    reset: vi.fn(),
  };
  return { stream, path: new FramedStream(stream as unknown as Stream) };
}

test("oversize length fails before reading or allocating the body", async () => {
  const header = new Uint8Array(4);
  new DataView(header.buffer).setUint32(0, 0xffff_ffff);
  const { stream, path } = input([header, Uint8Array.of(99)]);
  await expect(path.read()).rejects.toThrow(/exceeds limit/);
  expect(stream.read).toHaveBeenCalledTimes(1);
  expect(stream.reset).toHaveBeenCalledOnce();
  await expect(path.read()).rejects.toThrow(/exceeds limit/);
  expect(() => path.send(Uint8Array.of(0))).toThrow(/exceeds limit/);
});

test.each([[Uint8Array.of(0, 0)], [Uint8Array.of(0, 0, 0, 2, 7)]])(
  "truncated frame fails the path",
  async (...chunks) => {
    const { stream, path } = input(chunks);
    await expect(path.read()).rejects.toThrow(/truncated/);
    expect(stream.reset).toHaveBeenCalledOnce();
  },
);

test("empty and maximum messages round trip across fragmented and coalesced chunks", async () => {
  const message = new Uint8Array(MAX_WIRE_MESSAGE).fill(7);
  const bytes = concat(frame(new Uint8Array(0)), frame(message));
  const { path } = input([bytes.subarray(0, 1), bytes.subarray(1, 6), bytes.subarray(6)]);
  expect(await path.read()).toEqual(new Uint8Array(0));
  expect(await path.read()).toEqual(message);
  const { path: sender, stream } = input([]);
  sender.send(new Uint8Array(0));
  sender.send(message);
  expect(stream.write.mock.calls.map(([bytes]) => bytes)).toEqual([
    frame(new Uint8Array(0)),
    frame(message),
  ]);
  expect(() => sender.send(new Uint8Array(MAX_WIRE_MESSAGE + 1))).toThrow(/exceeds limit/);
  expect(stream.write).toHaveBeenCalledTimes(2);
});

// Only the test responder needs to accept IK; the package facade dials.
async function accept(
  path: MsgPath,
  network: Bytes,
  keypair: Keypair,
  remote: Bytes,
  credentials: Uint8Array[] = [],
): Promise<Conn> {
  const first = await path.read();
  expect(first.subarray(0, 2)).toEqual(Uint8Array.of(1, 1));
  const hs = await Handshake.create({
    pattern: "IK",
    initiator: false,
    static: keypair,
    prologue: prologue(TEST_APP, network, 1),
  });
  const payload = await hs.readMessage(first.subarray(2));
  // The dialer states its features, so the payload is never empty.
  const stated = fromBinary(CredentialsSchema, payload);
  expect(stated.records).toEqual(credentials);
  expect(stated.features).toBe(FEATURE_GENESIS_RETIRE);
  expect(hs.remoteStatic).toEqual(remote);
  path.send(await hs.writeMessage(new Uint8Array(0)));
  return new Conn(path, hs, remote, defaultLimits, false);
}

async function connections(
  a: MsgPath,
  b: MsgPath,
  credentials?: Uint8Array[],
): Promise<[Conn, Conn]> {
  const network = new Uint8Array(32).fill(3);
  const local = await generateKeypair();
  const remote = await generateKeypair();
  const both = await Promise.all([
    dialPath(a, {
      app: TEST_APP,
      network,
      keypair: local,
      remote: remote.publicKey,
      ...(credentials && { credentials }),
    }),
    accept(b, network, remote, local.publicKey, credentials),
  ]);
  opened.push(...both);
  return both;
}

async function paths(
  a: { openStream(): Stream },
  b: { acceptStream(): Promise<Stream> },
): Promise<[FramedStream, FramedStream]> {
  const st = a.openStream();
  const peer = await b.acceptStream();
  return [new FramedStream(st), new FramedStream(peer)];
}

test("full IK and application stream inside another encrypted Conn", async () => {
  const mux: [Session, Session] = testPair();
  opened.push(...mux);
  const outer = await connections(...(await paths(...mux)));
  const incomingPath = Promise.withResolvers<Stream>();
  registerService(outer[1], 3, incomingPath.resolve);
  const forwarded = openServiceStream(outer[0], 3);
  const [inner, remote] = await connections(
    new FramedStream(forwarded),
    new FramedStream(await incomingPath.promise),
  );
  const app = inner.openStream();
  const peer = await remote.acceptStream();
  const message = new Uint8Array(300_000).fill(7);
  const sent = app.write(message).then(() => app.closeWrite());
  let received = 0;
  for (let chunk = await peer.read(); chunk; chunk = await peer.read()) {
    expect(chunk).toEqual(message.subarray(received, received + chunk.length));
    received += chunk.length;
  }
  await sent;
  expect(received).toBe(message.length);
  await peer.write(Uint8Array.of(42));
  await peer.closeWrite();
  expect(await app.read()).toEqual(Uint8Array.of(42));
  expect(await app.read()).toBeNull();
});

test("tryRead drains complete buffered messages without an extra stream read", async () => {
  const { path, stream } = input([
    concat(frame(Uint8Array.of(7)), frame(Uint8Array.of(9)), frame(new Uint8Array(0))),
  ]);
  expect(path.tryRead()).toBeUndefined();
  expect(await path.read()).toEqual(Uint8Array.of(7));
  expect(path.tryRead()).toEqual(Uint8Array.of(9));
  expect(path.tryRead()).toEqual(new Uint8Array(0));
  expect(path.tryRead()).toBeUndefined();
  expect(stream.read).toHaveBeenCalledTimes(1);
});

test("a stalled framed stream bounds queued outgoing messages", () => {
  const { stream, path } = input([]);
  stream.write.mockImplementation(() => new Promise<void>(() => {}));
  const message = new Uint8Array(MAX_WIRE_MESSAGE);
  expect(() => {
    for (let i = 0; i < 2000; i++) path.send(message);
  }).toThrow(/queue limit/);
  expect(path.pending).toBeLessThanOrEqual(MAX_CONN_WINDOW + (1 << 20));
  expect(stream.reset).toHaveBeenCalledOnce();
});

test.for([[], Array.from({ length: 16 }, (_, i) => Uint8Array.of(i))])(
  "IK carries credentials over a bounded message path",
  async (credentials) => {
    const mux = testPair();
    opened.push(...mux);
    const [conn, peer] = await connections(...(await paths(...mux)), credentials);
    const stream = conn.openStream();
    const incoming = await peer.acceptStream();
    await stream.write(Uint8Array.of(42));
    await stream.closeWrite();
    expect(await incoming.read()).toEqual(Uint8Array.of(42));
  },
);
