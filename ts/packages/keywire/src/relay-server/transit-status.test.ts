import { bytesToHex } from "@noble/hashes/utils.js";
import { expect, test, vi } from "vitest";
import { paths } from "../guest/test-path.ts";
import { type Bytes, generateKeypair } from "../noise/crypto.ts";
import { bytes, type Cleanup, helloOf, nodeAt, now, testRelay, world } from "./test-relay.ts";
import { circuit, register } from "./test-transit.ts";

// Every failure that reaches the nested link ends with a status the caller
// can read, instead of a bare close: refused (0) for a hello or a ticket the
// terminal will not admit, unreachable (3) for a delivery that failed.
async function terminal(delivery: (s: import("../mux/stream.ts").Stream) => void) {
  const cleanup: Cleanup = [];
  vi.spyOn(Date, "now").mockReturnValue(now);
  const w = await world();
  const keypair = await generateKeypair();
  const first = await generateKeypair();
  const pins = {
    scope: bytesToHex(w.network),
    network: w.network,
    id: bytes(3),
    host: "last.test",
    key: keypair.publicKey,
    first: first.publicKey,
    generation: 1n,
    binding: bytes(4),
    manifest: bytes(5),
    expires: now + 60000,
  };
  const { relay } = testRelay(cleanup, { keypair, terminal: pins });
  const { conn } = await nodeAt(relay, w.network, w.remote, w.nodeCredentials, cleanup);
  await register(conn, pins.id, delivery);
  async function dial(nonce: number, hello: Bytes) {
    const { local, remote } = await paths(cleanup);
    const admission = relay.admit(`/${pins.scope}`, undefined, true);
    if (!admission.ok) throw new Error("admission refused");
    const served = admission.serve(remote);
    const c = await circuit(
      { read: () => local.read(), send: async (b) => local.send(b), close: () => local.close() },
      pins,
      first,
      w.second,
      w.nodeId,
      nonce,
      hello,
    );
    cleanup.push(c);
    return { ...c, served };
  }
  const close = () => {
    for (const c of cleanup.reverse()) c.close();
    vi.restoreAllMocks();
  };
  return { w, dial, close };
}

const ready = (s: import("../mux/stream.ts").Stream) => void s.write(Uint8Array.of(1));

test("a hello the terminal will not admit is answered with status 0", async () => {
  const t = await terminal(ready);
  try {
    // A member is no owner and may not open a circuit.
    const refused = await t.dial(1, helloOf(t.w.memberCredentials));
    expect(await refused.inner.exact(1)).toEqual(Uint8Array.of(0));
    const garbage = await t.dial(2, Uint8Array.of(0xff, 0xff, 0xff));
    expect(await garbage.inner.exact(1)).toEqual(Uint8Array.of(0));
  } finally {
    t.close();
  }
});

test("a replayed ticket is answered with status 0", async () => {
  const t = await terminal(ready);
  try {
    const first = await t.dial(7, helloOf(t.w.secondCredentials));
    expect(await first.inner.exact(1)).toEqual(Uint8Array.of(1));
    const replay = await t.dial(7, helloOf(t.w.secondCredentials));
    expect(await replay.inner.exact(1)).toEqual(Uint8Array.of(0));
  } finally {
    t.close();
  }
});

test("a delivery the registered target does not confirm is answered with status 3", async () => {
  const t = await terminal((s) => void s.write(Uint8Array.of(0)));
  try {
    const failed = await t.dial(9, helloOf(t.w.secondCredentials));
    expect(await failed.inner.exact(1)).toEqual(Uint8Array.of(3));
  } finally {
    t.close();
  }
});
