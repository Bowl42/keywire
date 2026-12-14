// Stream compression between TypeScript devices (spec/compression.md):
// features stated in the handshake, mixed with devices stating none.
import { ed25519 } from "@noble/curves/ed25519.js";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { deflate } from "./compress/index.ts";
import {
  acceptPath,
  type CompressionMode,
  type Conn,
  checkLoopbackView,
  dialPath,
  FEATURE_ROSTER_V2,
  FEATURE_STREAM_ENCODINGS,
} from "./conn.ts";
import { FramedStream } from "./framed-stream.ts";
import { RecordKind } from "./gen/keywire/v1/roster_pb.ts";
import { bytes, now, record } from "./guest/test-fixture.ts";
import type { Stream } from "./mux/stream.ts";
import { testPair } from "./mux/test-pair.ts";
import { type Bytes, generateKeypair } from "./noise/crypto.ts";
import { networkID } from "./roster/envelope.ts";
import { Roster } from "./roster/state.ts";
import { TEST_APP } from "./test-app.ts";

const opened: { close(): void }[] = [];
beforeEach(() => vi.useFakeTimers({ toFake: ["Date"], now }));
afterEach(() => {
  vi.useRealTimers();
  for (const c of opened.splice(0)) c.close();
});

const signer = bytes(1);
const network = networkID(ed25519.getPublicKey(signer)).slice();

// connect dials a member from a Node, each stating features unless told
// to state none, and counts the bytes the path carries.
async function connect(
  dialerOff: boolean,
  acceptorOff: boolean,
  modes: [CompressionMode?, CompressionMode?] = [],
) {
  const node = await generateKeypair();
  const member = await generateKeypair();
  const genesis = record(network, signer, {
    kind: RecordKind.OWNER_ADD,
    subjectSigningKey: ed25519.getPublicKey(signer),
    subjectNoiseKey: node.publicKey,
    nodeId: bytes(6, 16),
    name: "Node",
  });
  const grant = record(network, signer, {
    kind: RecordKind.MEMBER,
    subjectNoiseKey: member.publicKey,
    expiresMs: BigInt(now + 60_000),
    name: "Member",
  });
  const roster = Roster.open(network, [genesis, grant], now);
  const mux = testPair();
  opened.push(...mux);
  const stream = mux[0].openStream();
  const paths = [new FramedStream(stream), new FramedStream(await mux[1].acceptStream())];
  // wire counts what both sides send.
  let wire = 0;
  for (const p of paths) {
    const send = p.send.bind(p);
    p.send = (m: Bytes) => {
      wire += m.length;
      send(m);
    };
  }
  const dialed = dialPath(paths[0]!, {
    app: TEST_APP,
    network,
    keypair: node,
    remote: member.publicKey,
    ...(!dialerOff && { compression: deflate }),
    ...(modes[0] && { compressionMode: modes[0] }),
  });
  const accepted = acceptPath(paths[1]!, {
    app: TEST_APP,
    network,
    keypair: member,
    roster,
    ...(!acceptorOff && { compression: deflate }),
    ...(modes[1] && { compressionMode: modes[1] }),
  });
  dialed.catch(() => {});
  const [a, b] = await Promise.all([dialed, accepted]);
  opened.push(a, b);
  return { dialed: a, accepted: b, wire: () => wire };
}

async function readAll(st: Stream): Promise<Uint8Array> {
  const parts: Uint8Array[] = [];
  for (let c = await st.read(); c; c = await st.read()) parts.push(c.slice());
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

const log = new TextEncoder().encode(
  Array.from(
    { length: 3000 },
    (_, i) => `{"type":"delta","session":"9f3c","seq":${i},"role":"assistant","text":"chunk"}\n`,
  ).join(""),
);

// roundTrip sends log from the dialer, many small writes, and echoes it.
async function roundTrip(dialed: Conn, accepted: Conn, compress: boolean) {
  const st = dialed.openStream({ compress });
  const incoming = accepted.acceptStream();
  for (let off = 0; off < log.length; off += 80) await st.write(log.subarray(off, off + 80));
  await st.closeWrite();
  const peer = await incoming;
  expect(await readAll(peer)).toEqual(log);
  await peer.write(log);
  await peer.closeWrite();
  expect(await readAll(st)).toEqual(log);
  return { st, peer };
}

test("both stating the feature, a stream asking for compression is compressed", async () => {
  const { dialed, accepted, wire } = await connect(false, false);
  expect(dialed.features).toBe(FEATURE_STREAM_ENCODINGS | FEATURE_ROSTER_V2);
  expect(accepted.features).toBe(FEATURE_STREAM_ENCODINGS | FEATURE_ROSTER_V2);
  const before = wire();
  const { st, peer } = await roundTrip(dialed, accepted, true);
  expect(st.compressed).toBe(true);
  expect(peer.compressed).toBe(true);
  expect(wire() - before).toBeLessThan(log.length / 4);
});

test("a stream not asking for compression is not compressed", async () => {
  const { dialed, accepted, wire } = await connect(false, false);
  const before = wire();
  const { st, peer } = await roundTrip(dialed, accepted, false);
  expect(st.compressed).toBe(false);
  expect(peer.compressed).toBe(false);
  expect(wire() - before).toBeGreaterThan(log.length);
});

for (const [dialerOff, acceptorOff, name] of [
  [true, false, "a dialer stating no features (an older one)"],
  [false, true, "a responder stating no features (an older one)"],
  [true, true, "neither stating features"],
] as const) {
  test(`with ${name}, a stream asking for compression works uncompressed`, async () => {
    // An older dialer refuses any payload in message 2: the connection
    // being made shows the responder sent none.
    const { dialed, accepted } = await connect(dialerOff, acceptorOff);
    expect(dialed.features & FEATURE_STREAM_ENCODINGS).toBe(0n);
    expect(accepted.features & FEATURE_STREAM_ENCODINGS).toBe(0n);
    const { st, peer } = await roundTrip(dialed, accepted, true);
    expect(st.compressed).toBe(false);
    expect(peer.compressed).toBe(false);
  });
}

test("the accepting side compresses its replies, or not, as it chooses", async () => {
  const { dialed, accepted, wire } = await connect(false, false);
  const st = dialed.openStream({ compress: true });
  await st.write(Uint8Array.of(1));
  const peer = await accepted.acceptStream();
  peer.setWriteCompression(false);
  const before = wire();
  await peer.write(log);
  await peer.closeWrite();
  expect(await readAll(st)).toEqual(log);
  // The reply went plain, as it was.
  expect(wire() - before).toBeGreaterThan(log.length);
  const again = dialed.openStream({ compress: true });
  await again.write(Uint8Array.of(1));
  const peer2 = await accepted.acceptStream();
  const before2 = wire();
  await peer2.write(log);
  await peer2.closeWrite();
  expect(await readAll(again)).toEqual(log);
  expect(wire() - before2).toBeLessThan(log.length / 4);
});

test('compressionMode "off": streams opened uncompressed, replies plain', async () => {
  const { dialed } = await connect(false, false, ["off", "off"]);
  // Never loopback here: TypeScript does not know its socket.
  expect(dialed.loopback).toBe(false);
  expect(dialed.openStream({ compress: true }).compressed).toBe(false);
  // A peer that compresses opens a compressed stream: replies go plain.
  const forced = await connect(false, false, ["force", "off"]);
  const st = forced.dialed.openStream({ compress: true });
  expect(st.compressed).toBe(true);
  await st.write(Uint8Array.of(1));
  const peer = await forced.accepted.acceptStream();
  expect(peer.compressed).toBe(true);
  peer.setWriteCompression(true);
  const before = forced.wire();
  await peer.write(log);
  await peer.closeWrite();
  expect(await readAll(st)).toEqual(log);
  expect(forced.wire() - before).toBeGreaterThan(log.length);
});

test("a compression mode is one of the three, or refused", async () => {
  await expect(connect(false, false, ["fast" as CompressionMode])).rejects.toThrow(
    /compressionMode/,
  );
});

test("a loopback view is checked strictly", () => {
  const view = (a: number[], b: number[]) => {
    const v = new Uint8Array(36);
    v.set(a, 0);
    v.set(b, 18);
    return v;
  };
  const v4 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1, 0x1f, 0x90];
  const v6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xc3, 0x50];
  expect(() => checkLoopbackView(view(v4, v6), 1n)).not.toThrow();
  expect(() => checkLoopbackView(new Uint8Array(0), 0n)).not.toThrow();
  expect(() => checkLoopbackView(view(v4, v6), 0n)).toThrow();
  expect(() => checkLoopbackView(view(v4, v6).subarray(0, 35), 1n)).toThrow();
  const other = [...v4];
  other[12] = 10;
  expect(() => checkLoopbackView(view(v4, other), 1n)).toThrow();
  // A proof is 32 bytes, with a view.
  expect(() => checkLoopbackView(view(v4, v6), 1n, new Uint8Array(32))).not.toThrow();
  expect(() => checkLoopbackView(view(v4, v6), 1n, new Uint8Array(31))).toThrow();
  expect(() => checkLoopbackView(new Uint8Array(0), 1n, new Uint8Array(32))).toThrow();
});
