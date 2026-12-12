import { afterEach, expect, test, vi } from "vitest";
import { paths } from "../guest/test-path.ts";
import { type Bytes, generateKeypair } from "../noise/crypto.ts";
import { Handshake } from "../noise/handshake.ts";
import type { Cleanup } from "./test-relay.ts";
import { Link } from "./transit-link.ts";

const cleanup: Cleanup = [];
afterEach(() => {
  for (const c of cleanup.splice(0).reverse()) c.close();
  vi.useRealTimers();
});
const empty = new Uint8Array();
const payload = Uint8Array.of(1, 2, 3);

async function pair() {
  const { local, remote } = await paths(cleanup);
  const key = await generateKeypair();
  const peer = await Handshake.create({
    pattern: "IK",
    initiator: true,
    static: await generateKeypair(),
    remoteStatic: key.publicKey,
    prologue: empty,
  });
  const hs = await Handshake.create({
    pattern: "IK",
    initiator: false,
    static: key,
    prologue: empty,
  });
  await hs.readMessage(await peer.writeMessage(empty));
  await peer.readMessage(await hs.writeMessage(empty));
  const abort = vi.fn(() => link.close());
  const link: Link = new Link(
    { read: () => remote.read(), send: async (b) => remote.send(b) },
    hs,
    abort,
    16384,
  );
  cleanup.push(link);
  const { recv, send } = peer.ciphers();
  return {
    link,
    abort,
    put: async (b: Bytes) => local.send(await send.encryptWithAd(empty, b)),
    get: async () => recv.decryptWithAd(empty, await local.read()),
  };
}

test("a blocked sink retains both records without blocking reverse credits", async () => {
  const { link, put, get } = await pair();
  await put(payload);
  await put(payload);
  expect(await link.exact(1)).toEqual(payload.slice(0, 1));
  await link.write(payload);
  await link.write(payload);
  expect(await get()).toEqual(payload);
  expect(await get()).toEqual(payload);
  const third = link.write(payload);
  await put(empty);
  await third;
  expect(await get()).toEqual(payload);
  expect(await link.read()).toEqual(payload.slice(1));
  expect(await get()).toEqual(empty);
  expect(await link.read()).toEqual(payload);
  expect(await get()).toEqual(empty);
});

test("credit starvation also ends a nested ACK blocked on the outer link", async () => {
  const { link } = await pair();
  await link.write(payload);
  await link.write(payload);
  vi.useFakeTimers();
  const stalled = link.nested().send(new Uint8Array(16));
  const rejected = expect(stalled).rejects.toThrow();
  await vi.advanceTimersByTimeAsync(30000);
  await rejected;
  await expect(link.write(payload)).rejects.toThrow();
});

test("surplus credit and a third unread frame abort the circuit", async () => {
  for (const frames of [[empty], [payload, payload, payload]]) {
    const { put, abort } = await pair();
    for (const frame of frames) await put(frame);
    await vi.waitFor(() => expect(abort).toHaveBeenCalledOnce());
  }
});
