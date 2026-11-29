import { fromBinary } from "@bufbuild/protobuf";
import { afterEach, expect, test, vi } from "vitest";
import { Conn, defaultLimits, relayPrologue } from "./conn.ts";
import { FramedStream } from "./framed-stream.ts";
import { RelayHelloSchema } from "./gen/keywire/v1/relay_pb.ts";
import { testPair } from "./mux/test-pair.ts";
import { generateKeypair } from "./noise/crypto.ts";
import { Handshake } from "./noise/handshake.ts";
import { dialRelay } from "./relay.ts";
import { TEST_APP } from "./test-app.ts";
import { WsPath } from "./ws.ts";

const empty = new Uint8Array(0);
const url = "wss://relay.test/ws";
const cleanup: (() => void)[] = [];

afterEach(() => {
  for (const close of cleanup.splice(0)) close();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

async function fakeRelay(reply = true, wrongNetwork = false) {
  const network = new Uint8Array(32).fill(9);
  const keypair = await generateKeypair();
  const relayKey = await generateKeypair();
  const [a, b] = testPair();
  cleanup.push(
    () => a.close(),
    () => b.close(),
  );
  const stream = a.openStream();
  const peer = await b.acceptStream();
  const local = new FramedStream(stream);
  const remote = new FramedStream(peer);
  vi.spyOn(WsPath, "open").mockResolvedValue(local as unknown as WsPath);
  const received = Promise.withResolvers<void>();
  const hs = await Handshake.create({
    pattern: "XX",
    initiator: false,
    static: relayKey,
    prologue: relayPrologue(wrongNetwork ? new Uint8Array(32) : network, 4),
  });
  const handshake = (async () => {
    const first = await remote.read();
    expect(first.subarray(0, 2)).toEqual(Uint8Array.of(1, 4));
    expect(first.subarray(2, 34)).toEqual(network);
    expect(await hs.readMessage(first.subarray(34))).toEqual(empty);
    received.resolve();
    if (!reply) return;
    remote.send(await hs.writeMessage(empty));
    const hello = fromBinary(RelayHelloSchema, await hs.readMessage(await remote.read()));
    const conn = new Conn(remote, hs, keypair.publicKey, defaultLimits, false);
    cleanup.push(() => conn.close());
    return { hello, conn };
  })();
  return {
    options: {
      app: TEST_APP,
      network,
      keypair,
      credentials: [Uint8Array.of(1, 2), Uint8Array.of(3)],
    },
    relayKey,
    local,
    handshake,
    received: received.promise,
  };
}

test("sends the relay header and XX hello, then carries mux streams with the relay as peer", async () => {
  const f = await fakeRelay();
  const conn = await dialRelay(url, f.options);
  cleanup.push(() => conn.close());
  const remote = (await f.handshake)!;
  expect(remote.hello.records).toEqual(f.options.credentials);
  expect(conn.peer).toEqual(f.relayKey.publicKey);
  expect(remote.conn.peer).toEqual(f.options.keypair.publicKey);
  const accepted = remote.conn.acceptStream();
  await conn.openStream().write(Uint8Array.of(42));
  expect(await (await accepted).read()).toEqual(Uint8Array.of(42));
});

test("times out when the relay sends no reply and closes the attempt", async () => {
  const f = await fakeRelay(false);
  vi.useFakeTimers();
  const close = vi.spyOn(f.local, "close");
  const pending = dialRelay(url, {
    ...f.options,
    limits: { ...defaultLimits, handshakeTimeoutMs: 50 },
  });
  const rejected = expect(pending).rejects.toThrow("handshake timed out");
  await f.received;
  await vi.advanceTimersByTimeAsync(50);
  await rejected;
  await f.handshake;
  expect(close).toHaveBeenCalled();
  expect(vi.getTimerCount()).toBe(0);
});

test("cancels a relay handshake without leaving its timeout running", async () => {
  const f = await fakeRelay(false);
  vi.useFakeTimers();
  const controller = new AbortController();
  const pending = dialRelay(url, { ...f.options, signal: controller.signal });
  const rejected = expect(pending).rejects.toThrow();
  await f.received;
  controller.abort();
  await rejected;
  await f.handshake;
  expect(vi.getTimerCount()).toBe(0);
});

test("binds the relay handshake to the network prologue", async () => {
  const f = await fakeRelay(true, true);
  const rejected = expect(f.handshake).rejects.toThrow();
  await expect(dialRelay(url, f.options)).rejects.toThrow("handshake with relay");
  await rejected;
});

test("rejects invalid network and credential limits before opening a socket", async () => {
  const keypair = await generateKeypair();
  const open = vi.spyOn(WsPath, "open");
  await expect(dialRelay(url, { network: empty, keypair })).rejects.toThrow("32 bytes");
  await expect(
    dialRelay(url, { network: new Uint8Array(32), keypair, credentials: Array(17).fill(empty) }),
  ).rejects.toThrow("too many credentials");
  expect(open).not.toHaveBeenCalled();
});
