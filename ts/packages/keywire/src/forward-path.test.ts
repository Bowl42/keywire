import { fromBinary } from "@bufbuild/protobuf";
import { afterEach, describe, expect, test, vi } from "vitest";
import {
  Conn,
  defaultLimits,
  dialPath,
  FEATURE_GENESIS_RETIRE,
  prologue,
  registerService,
} from "./conn.ts";
import { dialVia, dialViaRelay, forwardError } from "./forward.ts";
import { FramedStream } from "./framed-stream.ts";
import { ForwardStatus } from "./gen/keywire/v1/forward_pb.ts";
import { CredentialsSchema } from "./gen/keywire/v1/roster_pb.ts";
import type { MsgPath } from "./msg-path.ts";
import { testPair } from "./mux/test-pair.ts";
import { type Bytes, generateKeypair, type Keypair } from "./noise/crypto.ts";
import { Handshake } from "./noise/handshake.ts";
import { backends, useBackend } from "./noise/testutil.ts";
import { TEST_APP } from "./test-app.ts";

const opened: { close(): void }[] = [];
afterEach(() => {
  for (const conn of opened.splice(0)) conn.close();
});
const network = new Uint8Array(32).fill(7);
const node = new Uint8Array(16).fill(9);

async function accept(path: MsgPath, keypair: Keypair, credentials: Bytes[] = []): Promise<Conn> {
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
  path.send(await hs.writeMessage(new Uint8Array(0)));
  const conn = new Conn(path, hs, hs.remoteStatic!, defaultLimits, false);
  opened.push(conn);
  return conn;
}

async function carrier(credentials: Bytes[] = []): Promise<[Conn, Conn]> {
  const mux = testPair();
  opened.push(...mux);
  const a = await generateKeypair();
  const b = await generateKeypair();
  const stream = mux[0].openStream();
  const paths = [new FramedStream(stream), new FramedStream(await mux[1].acceptStream())];
  const [dialed, accepted] = await Promise.all([
    dialPath(paths[0]!, { app: TEST_APP, network, keypair: a, remote: b.publicKey, credentials }),
    accept(paths[1]!, b, credentials),
  ]);
  opened.push(dialed);
  return [dialed, accepted];
}

describe.each(backends)("%s forwarding", (_name, backend) => {
  useBackend(backend);

  test("dialPath sends credentials for direct IK", async () => {
    await carrier([Uint8Array.of(7, 8), Uint8Array.of(9)]);
  });

  test.each([
    ["dialVia names the target by key", false],
    ["dialViaRelay names the target Node by id", true],
  ])("%s, then runs IK with credentials after the status", async (_name, relayed) => {
    const [via, forwarder] = await carrier();
    const keypair = await generateKeypair();
    const target = await generateKeypair();
    const credentials = [Uint8Array.of(4, 5, 6)];
    const accepted = Promise.withResolvers<Conn>();
    registerService(forwarder, 2, (stream) => {
      void (async () => {
        expect(await stream.read()).toEqual(relayed ? node : target.publicKey);
        await stream.write(Uint8Array.of(ForwardStatus.OK));
        return accept(new FramedStream(stream), target, credentials);
      })().then(accepted.resolve, accepted.reject);
    });
    const opts = { app: TEST_APP, network, keypair, remote: target.publicKey, credentials };
    const forwarded = relayed ? await dialViaRelay(via, node, opts) : await dialVia(via, opts);
    opened.push(forwarded);
    const peer = await accepted.promise;
    const stream = forwarded.openStream();
    const incoming = await peer.acceptStream();
    await stream.write(Uint8Array.of(42));
    expect(await incoming.read()).toEqual(Uint8Array.of(42));
  });

  test.each([
    ForwardStatus.NOT_ADMITTED,
    ForwardStatus.UNREACHABLE,
    ForwardStatus.BUSY,
    ForwardStatus.REFUSED,
    255,
  ])("dialVia exposes a typed status error for %i", async (status) => {
    const [via, forwarder] = await carrier();
    registerService(forwarder, 2, (stream) => {
      void stream.write(Uint8Array.of(status));
    });
    const target = await generateKeypair();
    await expect(
      dialVia(via, {
        app: TEST_APP,
        network,
        keypair: target,
        remote: target.publicKey,
      }),
    ).rejects.toThrow(forwardError(status, target.publicKey).message);
  });

  test("a silent forwarder times out and resets the stream", async () => {
    const [via, forwarder] = await carrier();
    const asked = Promise.withResolvers<void>();
    const reset = Promise.withResolvers<unknown>();
    registerService(forwarder, 2, (stream) => {
      void (async () => {
        await stream.read();
        asked.resolve();
        await stream.read();
      })().then(reset.resolve, reset.resolve);
    });
    const target = await generateKeypair();
    // The timeout runs only once the forwarder holds the request. A stream
    // reset before its OPEN is written is never sent, so a timer that beats
    // the session's flush (a stalled runner) would leave no handler to see it.
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      const dialed = dialVia(via, {
        app: TEST_APP,
        network,
        keypair: target,
        remote: target.publicKey,
        limits: { ...defaultLimits, handshakeTimeoutMs: 50 },
      });
      const failed = expect(dialed).rejects.toThrow();
      await asked.promise;
      await vi.advanceTimersByTimeAsync(50);
      await failed;
      await expect(reset.promise).resolves.toMatchObject({ remote: true });
    } finally {
      vi.useRealTimers();
    }
  });

  test("a relay's target is a 16-byte node id, the remote always a 32-byte key", async () => {
    const [via] = await carrier();
    const target = await generateKeypair();
    for (const [id, remote] of [
      [target.publicKey, target.publicKey],
      [node, new Uint8Array(16)],
    ] as const) {
      await expect(
        dialViaRelay(via, id, { app: TEST_APP, network, keypair: target, remote }),
      ).rejects.toThrow(/16-byte node id/);
    }
    await expect(
      dialVia(via, { app: TEST_APP, network, keypair: target, remote: node }),
    ).rejects.toThrow(/32-byte remote key/);
  });
});
