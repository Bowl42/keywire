import { fromBinary } from "@bufbuild/protobuf";
import { afterEach, expect, test, vi } from "vitest";
import { Conn, defaultLimits, registerService, relayPrologue } from "./conn.ts";
import { FramedStream } from "./framed-stream.ts";
import { ForwardStatus } from "./gen/keywire/v1/forward_pb.ts";
import { RelayHelloSchema } from "./gen/keywire/v1/relay_pb.ts";
import { testPair } from "./mux/test-pair.ts";
import { generateKeypair } from "./noise/crypto.ts";
import { Handshake } from "./noise/handshake.ts";
import { pairRelay } from "./pair-relay.ts";
import { TEST_APP } from "./test-app.ts";
import { WsPath } from "./ws.ts";

const cleanup: (() => void)[] = [];

afterEach(() => {
  for (const close of cleanup.splice(0)) close();
  vi.restoreAllMocks();
});

test("asks the relay only for the named Node's pairing, under a key of its own", async () => {
  const network = new Uint8Array(32).fill(9);
  const node = new Uint8Array(16).fill(5);
  const device = await generateKeypair();
  const relayKey = await generateKeypair();
  const [a, b] = testPair();
  cleanup.push(
    () => a.close(),
    () => b.close(),
  );
  const local = new FramedStream(a.openStream());
  const remote = new FramedStream(await b.acceptStream());
  vi.spyOn(WsPath, "open").mockResolvedValue(local as unknown as WsPath);
  const close = vi.spyOn(local, "close");
  const relay = (async () => {
    const hs = await Handshake.create({
      pattern: "XX",
      initiator: false,
      static: relayKey,
      prologue: relayPrologue(network, 4),
    });
    const first = await remote.read();
    await hs.readMessage(first.subarray(34));
    remote.send(await hs.writeMessage(new Uint8Array(0)));
    const hello = fromBinary(RelayHelloSchema, await hs.readMessage(await remote.read()));
    const conn = new Conn(remote, hs, hs.remoteStatic!, defaultLimits, false);
    cleanup.push(() => conn.close());
    const asked = Promise.withResolvers<Uint8Array | null>();
    registerService(conn, 2, (stream) => {
      void (async () => {
        asked.resolve(await stream.read());
        await stream.write(Uint8Array.of(ForwardStatus.REFUSED));
      })();
    });
    return { hello, peer: hs.remoteStatic!, asked: await asked.promise };
  })();
  await expect(
    pairRelay("wss://relay.test/", node, {
      app: TEST_APP,
      network,
      keypair: device,
      remote: new Uint8Array(32).fill(7),
      secret: new Uint8Array(32),
      name: "Phone",
    }),
  ).rejects.toThrow("refused");
  const seen = await relay;
  expect(seen.hello.pairNode).toEqual(node);
  expect(seen.hello.records).toEqual([]);
  expect(seen.hello.guest).toBeUndefined();
  expect(seen.asked).toEqual(node);
  expect(seen.peer).not.toEqual(device.publicKey);
  expect(close).toHaveBeenCalled();
});
