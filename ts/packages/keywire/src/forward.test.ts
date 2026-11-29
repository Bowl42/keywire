import { expect, test } from "vitest";
import { KeywireError } from "./errors.ts";
import { forwardError } from "./forward.ts";
import { ForwardStatus } from "./gen/keywire/v1/forward_pb.ts";
import { TEST_APP } from "./test-app.ts";

test.each([
  [ForwardStatus.NOT_ADMITTED, "not-admitted"],
  [ForwardStatus.UNREACHABLE, "unreachable"],
  [ForwardStatus.BUSY, "busy"],
  [ForwardStatus.REFUSED, "refused"],
])("forward status %i maps to code %s", (status, code) => {
  const err = forwardError(status, new Uint8Array(32).fill(0xab));
  expect(err).toBeInstanceOf(KeywireError);
  expect(err).toMatchObject({ code });
  expect(err.message).toContain(`forwarding to ${"ab".repeat(32)}`);
});

test.each([ForwardStatus.UNSPECIFIED, 255])("forward status %i is no code", (status) => {
  const err = forwardError(status, new Uint8Array(16));
  expect(err).not.toBeInstanceOf(KeywireError);
  expect(err.message).toContain(`unknown status ${status}`);
});

test("cancelling a forward request resets its stream and leaves the intermediary connected", async () => {
  const { registerService } = await import("./conn.ts");
  const { dialVia } = await import("./forward.ts");
  const { generateKeypair } = await import("./noise/crypto.ts");
  const { connectionPair } = await import("./roster-sync/test-pair.ts");
  const [local, remote] = await connectionPair();
  const controller = new AbortController();
  const requested = Promise.withResolvers<void>();
  const reset = Promise.withResolvers<void>();
  registerService(remote, 2, (stream) => {
    void (async () => {
      await stream.read();
      requested.resolve();
      try {
        await stream.read();
      } catch {
        reset.resolve();
      }
    })();
  });
  try {
    const target = new Uint8Array(32).fill(7);
    const keypair = await generateKeypair();
    const pending = dialVia(local, {
      app: TEST_APP,
      network: new Uint8Array(32),
      keypair,
      remote: target,
      signal: controller.signal,
    });
    const rejected = expect(pending).rejects.toThrow();
    await requested.promise;
    controller.abort();
    await rejected;
    await reset.promise;
    const accepted = remote.acceptStream();
    const stream = local.openStream();
    await stream.write(Uint8Array.of(42));
    expect(await (await accepted).read()).toEqual(Uint8Array.of(42));
  } finally {
    local.close();
    remote.close();
  }
});

test("a member is dialed through the first Node to answer OK; a later one's stream is reset before any handshake", async () => {
  const { registerService } = await import("./conn.ts");
  const { dialMember } = await import("./forward.ts");
  const { generateKeypair } = await import("./noise/crypto.ts");
  const { connectionPair } = await import("./roster-sync/test-pair.ts");
  const [viaA, nodeA] = await connectionPair();
  const [viaB, nodeB] = await connectionPair();
  const handshake = Promise.withResolvers<Uint8Array | null>();
  const late = Promise.withResolvers<Uint8Array | null | "reset">();
  registerService(nodeA, 2, (stream) => {
    void (async () => {
      try {
        await stream.read();
        await stream.write(Uint8Array.of(ForwardStatus.OK));
        handshake.resolve(await stream.read());
      } catch (e) {
        handshake.reject(e);
      }
    })();
  });
  registerService(nodeB, 2, (stream) => {
    void (async () => {
      // B answers only once the dialer has taken A's answer and sent its
      // handshake through A; by then it has reset this stream.
      try {
        await stream.read();
        await handshake.promise;
        await stream.write(Uint8Array.of(ForwardStatus.OK));
        late.resolve(await stream.read());
      } catch {
        late.resolve("reset");
      }
    })();
  });
  const controller = new AbortController();
  try {
    const pending = dialMember([viaA, viaB], {
      app: TEST_APP,
      network: new Uint8Array(32),
      keypair: await generateKeypair(),
      remote: new Uint8Array(32).fill(7),
      signal: controller.signal,
    });
    const failed = expect(pending).rejects.toThrow();
    // The winner carries the handshake's first message.
    expect((await handshake.promise)?.length).toBeGreaterThan(2);
    // The later one carries nothing.
    expect(await late.promise).toBe("reset");
    controller.abort();
    await failed;
  } finally {
    for (const c of [viaA, nodeA, viaB, nodeB]) c.close();
  }
});

test("a member every Node is busy for is unreachable, and busy", async () => {
  const { registerService } = await import("./conn.ts");
  const { dialMember } = await import("./forward.ts");
  const { isKeywireError } = await import("./errors.ts");
  const { generateKeypair } = await import("./noise/crypto.ts");
  const { connectionPair } = await import("./roster-sync/test-pair.ts");
  const pairs = [await connectionPair(), await connectionPair()];
  for (const [, node] of pairs)
    registerService(node, 2, (stream) => {
      void (async () => {
        await stream.read();
        await stream.write(Uint8Array.of(ForwardStatus.BUSY));
      })();
    });
  try {
    const failed = await dialMember(
      pairs.map(([via]) => via),
      {
        app: TEST_APP,
        network: new Uint8Array(32),
        keypair: await generateKeypair(),
        remote: new Uint8Array(32).fill(7),
      },
    ).catch((e: unknown) => e);
    expect(failed).toMatchObject({ code: "unreachable" });
    expect(isKeywireError(failed, "busy")).toBe(true);
    await expect(
      dialMember([], {
        app: TEST_APP,
        network: new Uint8Array(32),
        keypair: await generateKeypair(),
        remote: new Uint8Array(32).fill(7),
      }),
    ).rejects.toMatchObject({ code: "unreachable" });
  } finally {
    for (const pair of pairs) for (const c of pair) c.close();
  }
});
