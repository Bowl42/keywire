import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { ResetError } from "../mux/errors.ts";
import { generateKeypair } from "../noise/crypto.ts";
import { dialRelay } from "../relay.ts";
import { type Cleanup, nodeAt, now, openAt, testRelay, world } from "./test-relay.ts";

const cleanup: Cleanup = [];
beforeEach(() => vi.spyOn(Date, "now").mockReturnValue(now));
afterEach(() => {
  for (const c of cleanup.splice(0).reverse()) c.close();
  vi.restoreAllMocks();
});

// A relay is no application peer: it refuses at once an application stream
// that a member or an owner opens on its session, rather than leaving it
// unanswered.
test("refuses the application streams of members and owners", async () => {
  const w = await world();
  const { relay } = testRelay(cleanup, { keypair: await generateKeypair() });
  const node = await nodeAt(relay, w.network, w.remote, w.nodeCredentials, cleanup);
  openAt(relay, cleanup);
  const member = await dialRelay("wss://relay.test/", {
    network: w.network,
    keypair: w.client,
    credentials: w.memberCredentials,
  });
  cleanup.push(member);
  for (const conn of [node.conn, member]) {
    const st = conn.openStream();
    await st.write(new TextEncoder().encode("hello"));
    const read = st.read();
    const unanswered = new Promise((resolve) => setTimeout(() => resolve("unanswered"), 2_000));
    const outcome = await Promise.race([read.then(String, (e: unknown) => e), unanswered]);
    expect(outcome).toBeInstanceOf(ResetError);
  }
});
