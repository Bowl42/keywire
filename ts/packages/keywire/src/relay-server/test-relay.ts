import { create, toBinary } from "@bufbuild/protobuf";
import { ed25519 } from "@noble/curves/ed25519.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { vi } from "vitest";
import { Conn, defaultLimits, openServiceStream, prologue, registerService } from "../conn.ts";
import { FramedStream } from "../framed-stream.ts";
import { RelayHelloSchema } from "../gen/keywire/v1/relay_pb.ts";
import { RecordKind } from "../gen/keywire/v1/roster_pb.ts";
import { bytes, fixture, now, record } from "../guest/test-fixture.ts";
import { paths } from "../guest/test-path.ts";
import type { Stream } from "../mux/stream.ts";
import { type Bytes, generateKeypair, type Keypair } from "../noise/crypto.ts";
import { Handshake } from "../noise/handshake.ts";
import { dialRelayPath } from "../relay.ts";
import { TEST_APP } from "../test-app.ts";
import { WsPath } from "../ws.ts";
import type { RelayConfig } from "./config.ts";
import { Relay } from "./relay.ts";
import type { RelayRequest } from "./service.ts";
import type { RelayPath } from "./session.ts";

export type Cleanup = { close(): void }[];

// world is a Network with two Nodes and a member, beside the guest fixture's
// Networks; all records are synthetic.
export async function world() {
  const f = await fixture();
  const client = await generateKeypair();
  const second = await generateKeypair();
  const secondSeed = bytes(11);
  const secondNode = bytes(12, 16);
  const member = record(f.network, f.signer, {
    kind: RecordKind.MEMBER,
    subjectNoiseKey: client.publicKey,
    expiresMs: BigInt(now + 60_000),
    name: "Synthetic phone",
  });
  const secondAdd = record(f.network, f.signer, {
    kind: RecordKind.OWNER_ADD,
    subjectSigningKey: ed25519.getPublicKey(secondSeed),
    subjectNoiseKey: second.publicKey,
    nodeId: secondNode,
    name: "Synthetic second Node",
  });
  return {
    ...f,
    client,
    second,
    secondNode,
    secondSeed,
    memberCredentials: [f.genesis, member],
    nodeCredentials: [f.genesis],
    secondCredentials: [f.genesis, secondAdd],
  };
}

// serviceAt are the credentials of a service, w's owner admitting keypair as
// the Node node of the service whose signing key is of seed.
export function serviceAt(
  w: Awaited<ReturnType<typeof world>>,
  seed: Uint8Array,
  keypair: Keypair,
  node: Uint8Array,
  fields: { seq?: bigint; expiresMs?: bigint } = {},
) {
  const add = record(w.network, w.signer, {
    kind: RecordKind.SERVICE,
    subjectSigningKey: ed25519.getPublicKey(seed),
    subjectNoiseKey: keypair.publicKey,
    nodeId: node,
    expiresMs: BigInt(now + 60_000),
    name: "Synthetic service",
    app: "example.files",
    ...fields,
  });
  return [w.genesis, add];
}

export function testRelay(cleanup: Cleanup, cfg: Partial<RelayConfig> & { keypair: Keypair }) {
  const relay = new Relay(cfg);
  cleanup.push(relay);
  return { relay };
}

export function helloOf(records: Uint8Array[]) {
  return toBinary(RelayHelloSchema, create(RelayHelloSchema, { records }));
}

// dialAt opens an in-memory path to relay as a dial naming network, which
// the relay serves; req is the dial's request.
export async function dialAt(
  relay: Relay,
  network: Bytes,
  cleanup: Cleanup,
  wrap: (path: RelayPath) => RelayPath = (p) => p,
  req?: RelayRequest,
) {
  const admission = relay.admit(`/relay/${bytesToHex(network)}`, req);
  if (!admission.ok) throw new Error(`relay refused the dial: ${admission.status}`);
  const { local, remote } = await paths(cleanup);
  return { path: local, served: admission.serve(wrap(remote)) };
}

// session dials relay with hello and tells whether it was let in: an
// admitted session answers pings.
export async function session(
  relay: Relay,
  network: Bytes,
  hello: (binding: Uint8Array) => Uint8Array<ArrayBuffer>,
  cleanup: Cleanup,
  keypair?: Keypair,
  wrap?: (path: RelayPath) => RelayPath,
  req?: RelayRequest,
) {
  const { path, served } = await dialAt(relay, network, cleanup, wrap, req);
  const conn = await dialRelayPath(
    path,
    { network, keypair: keypair ?? (await generateKeypair()) },
    hello,
  );
  cleanup.push(conn);
  const admitted = await conn.probe(2_000).then(
    () => true,
    () => false,
  );
  return { conn, served, admitted };
}

// openAt makes WsPath.open dial relay in memory, as dialRelay and the other
// client entry points do.
export function openAt(relay: Relay, cleanup: Cleanup) {
  return vi.spyOn(WsPath, "open").mockImplementation(async (url) => {
    const network = new URL(url).pathname.split("/").at(-1)!;
    const { path } = await dialAt(relay, hexToBytes(network), cleanup);
    return path as unknown as WsPath;
  });
}

// nodeAt registers an owner Node at relay. Forwards to it on service 3 are
// answered by serve, by default as a Node answers members: IK and an echo
// of every stream; on 4 and 5 the bytes are echoed raw. wrap is the relay's
// end of the dial, and req its request.
export async function nodeAt(
  relay: Relay,
  network: Bytes,
  keypair: Keypair,
  credentials: Uint8Array[],
  cleanup: Cleanup,
  serve: (st: Stream) => Promise<unknown> = (st) => answerIK(st, network, keypair, cleanup),
  wrap?: (path: RelayPath) => RelayPath,
  req?: RelayRequest,
) {
  const { conn, admitted } = await session(
    relay,
    network,
    () => helloOf(credentials),
    cleanup,
    keypair,
    wrap,
    req,
  );
  if (!admitted) throw new Error("relay refused the Node");
  const opened: number[] = [];
  registerService(conn, 3, (st) => {
    opened.push(3);
    serve(st).catch(() => st.reset(1));
  });
  for (const service of [4, 5])
    registerService(conn, service, (st) => {
      opened.push(service);
      void echo(st);
    });
  return { conn, opened };
}

async function answerIK(st: Stream, network: Bytes, keypair: Keypair, cleanup: Cleanup) {
  const path = new FramedStream(st);
  const first = await path.read();
  const hs = await Handshake.create({
    pattern: "IK",
    initiator: false,
    static: keypair,
    prologue: prologue(TEST_APP, network),
  });
  await hs.readMessage(first.subarray(2));
  path.send(await hs.writeMessage(new Uint8Array(0)));
  const conn = new Conn(path, hs, hs.remoteStatic!, defaultLimits, false);
  cleanup.push(conn);
  for (;;) {
    const accepted = await conn.acceptStream().catch(() => undefined);
    if (!accepted) return;
    void echo(accepted);
  }
}

async function echo(st: Stream) {
  try {
    for (let chunk = await st.read(); chunk; chunk = await st.read()) await st.write(chunk);
    await st.closeWrite();
  } catch {
    // The test ended the stream.
  }
}

// forward asks the relay through conn for node and returns the status and,
// after OK, the stream the relay joined to the Node.
export async function forward(conn: Conn, node: Bytes) {
  const stream = openServiceStream(conn, 2);
  await stream.write(node);
  const reply = await stream.read();
  return { status: reply?.[0] ?? 0, stream };
}

export { bytes, now };
