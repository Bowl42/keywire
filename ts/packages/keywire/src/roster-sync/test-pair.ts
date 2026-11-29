import { Conn, defaultLimits } from "../conn.ts";
import { FramedStream } from "../framed-stream.ts";
import { testPair } from "../mux/test-pair.ts";
import { generateKeypair } from "../noise/crypto.ts";
import { Handshake } from "../noise/handshake.ts";

export async function connectionPair(): Promise<[Conn, Conn]> {
  const [a, b] = testPair();
  const local = await generateKeypair();
  const remote = await generateKeypair();
  const prologue = new Uint8Array(32).fill(3);
  const opener = await Handshake.create({
    pattern: "IK",
    initiator: true,
    prologue,
    static: local,
    remoteStatic: remote.publicKey,
  });
  const responder = await Handshake.create({
    pattern: "IK",
    initiator: false,
    prologue,
    static: remote,
  });
  await responder.readMessage(await opener.writeMessage(new Uint8Array(0)));
  await opener.readMessage(await responder.writeMessage(new Uint8Array(0)));
  const stream = a.openStream();
  const peer = await b.acceptStream();
  const ca = new Conn(new FramedStream(stream), opener, remote.publicKey, defaultLimits);
  const cb = new Conn(new FramedStream(peer), responder, local.publicKey, defaultLimits, false);
  void ca.closed.then(() => a.close());
  void cb.closed.then(() => b.close());
  return [ca, cb];
}
