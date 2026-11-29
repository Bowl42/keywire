import { fromBinary } from "@bufbuild/protobuf";
import { expect } from "vitest";
import { Conn, defaultLimits, prologue } from "../conn.ts";
import { FramedStream } from "../framed-stream.ts";
import { GuestHelloSchema } from "../gen/keywire/v1/guest_pb.ts";
import type { MsgPath } from "../msg-path.ts";
import { testPair } from "../mux/test-pair.ts";
import { Handshake } from "../noise/handshake.ts";
import { TEST_APP } from "../test-app.ts";
import { checkGuestHello } from "./hello.ts";
import { type fixture, now } from "./test-fixture.ts";

export async function paths(cleanup: { close(): void }[]) {
  const mux = testPair();
  cleanup.push(...mux);
  const stream = mux[0].openStream();
  const local = new FramedStream(stream);
  const remote = new FramedStream(await mux[1].acceptStream());
  return { local, remote };
}

export async function acceptGuest(
  path: MsgPath,
  f: Awaited<ReturnType<typeof fixture>>,
  cleanup: { close(): void }[],
  reply = new Uint8Array(0),
  setup?: (conn: Conn) => void,
) {
  const first = await path.read();
  expect(first.subarray(0, 2)).toEqual(Uint8Array.of(1, 5));
  const hs = await Handshake.create({
    pattern: "IK",
    initiator: false,
    static: f.remote,
    prologue: prologue(TEST_APP, f.network, 5),
  });
  const hello = fromBinary(GuestHelloSchema, await hs.readMessage(first.subarray(2)));
  checkGuestHello(hello, f.network, hs.remoteStatic!, f.remote.publicKey, now);
  path.send(await hs.writeMessage(reply));
  const conn = new Conn(path, hs, hs.remoteStatic!, defaultLimits, false);
  // Before any record of the guest's is read.
  setup?.(conn);
  cleanup.push(conn);
  return { conn, hs, hello };
}
