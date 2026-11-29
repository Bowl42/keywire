import { afterEach, beforeEach, describe, expect, inject, test, vi } from "vitest";
import { defaultLimits, openServiceStream, registerService } from "./conn.ts";
import { TokenKind } from "./gen/keywire/v1/guest_pb.ts";
import { bytes, fixture, now } from "./guest/test-fixture.ts";
import { acceptGuest, paths } from "./guest/test-path.ts";
import { dialGuestPath } from "./guest.ts";
import { dialGuestRelay } from "./guest-relay.ts";
import { CODE_REFUSED } from "./mux/frame.ts";
import type { Stream } from "./mux/stream.ts";
import { importKeypair } from "./noise/import.ts";
import { fromHex } from "./noise/testutil.ts";

const cleanup: { close(): void }[] = [];
afterEach(() => {
  for (const c of cleanup.splice(0)) c.close();
});

async function readAll(st: Stream): Promise<string> {
  let out = "";
  for (let c = await st.read(); c; c = await st.read()) out += new TextDecoder().decode(c);
  return out;
}

// The Go forward target serves guests on service 17 (interop/README.md).
test("an anonymous guest speaks an extension with the Go Node both ways", async () => {
  const echo = inject("echo");
  const conn = await dialGuestRelay(echo.relayURL, {
    app: "interop",
    network: fromHex(echo.network),
    keypair: await importKeypair(fromHex(echo.guestPkcs8), fromHex(echo.guestPublic)),
    remote: fromHex(echo.forwardKey),
    anonymous: true,
    token: fromHex(echo.guestShare),
  });
  cleanup.push(conn);
  const incoming = await conn.acceptExtensionStream();
  expect(incoming.service).toBe(17);
  expect(await readAll(incoming.stream)).toBe("hello guest");
  const st = conn.openExtensionStream(17);
  await st.write(new TextEncoder().encode("hi"));
  await st.closeWrite();
  expect(await readAll(st)).toBe("echo: hi");
  // It serves guests no other service.
  await expect(conn.openExtensionStream(18).read()).rejects.toMatchObject({
    code: CODE_REFUSED,
    remote: true,
  });
});

describe("against a stand-in Node", () => {
  beforeEach(() => vi.spyOn(Date, "now").mockReturnValue(now));
  afterEach(() => vi.restoreAllMocks());

  // connect dials a guest connection, with a share or not, to a stand-in
  // Node, whose side of it is node.
  async function connect(shared: boolean, extensionStreams = 0) {
    const f = await fixture();
    const { local, remote } = await paths(cleanup);
    const accepting = acceptGuest(remote, f, cleanup);
    const conn = await dialGuestPath(local, {
      ...f.opts,
      ...(shared ? { share: f.token(TokenKind.SHARE) } : {}),
      limits: { ...defaultLimits, extensionStreams },
    });
    cleanup.push(conn);
    return { ...f, conn, node: (await accepting).conn };
  }

  const code = (f: () => unknown) => {
    try {
      f();
    } catch (e) {
      return (e as { code?: string }).code;
    }
  };

  test("a guest with a share opens and accepts extension streams of any extension service", async () => {
    const f = await connect(true);
    // The Node serves service 20 to guests, echoing.
    registerService(f.node, 20, (stream) => {
      void (async () => {
        const got = await readAll(stream);
        await stream.write(new TextEncoder().encode(`echo ${got}`));
        await stream.closeWrite();
      })();
    });
    const out = f.conn.openExtensionStream(20);
    expect(out.peer).toEqual(f.remote.publicKey);
    await out.write(new TextEncoder().encode("hi"));
    await out.closeWrite();
    expect(await readAll(out)).toBe("echo hi");
    // It does not serve 21: the Node refuses.
    await expect(f.conn.openExtensionStream(21).read()).rejects.toMatchObject({
      code: CODE_REFUSED,
      remote: true,
    });
    for (const service of [0, 4, 15, 256, 16.5])
      expect(() => f.conn.openExtensionStream(service), `${service}`).toThrow(RangeError);

    // The Node opens services 20 and 255; the guest takes them in order.
    for (const service of [20, 255]) {
      const st = openServiceStream(f.node, service);
      await st.write(bytes(service, 3));
      await st.closeWrite();
    }
    for (const service of [20, 255]) {
      const got = await f.conn.acceptExtensionStream();
      expect(got.service).toBe(service);
      expect(got.stream.peer).toEqual(f.remote.publicKey);
      expect(await got.stream.read()).toEqual(bytes(service, 3));
      got.stream.reset(0);
    }
    // The guest's own Network services stay closed to the Node.
    await expect(openServiceStream(f.node, 1).read()).rejects.toMatchObject({ remote: true });

    const waiting = f.conn.acceptExtensionStream();
    f.conn.close();
    await expect(waiting).rejects.toThrow();
  });

  test("a guest takes at most limits.extensionStreams the Node opened and it has not accepted", async () => {
    const f = await connect(true, 1);
    const first = openServiceStream(f.node, 20);
    const second = openServiceStream(f.node, 20);
    await expect(second.read()).rejects.toMatchObject({ code: CODE_REFUSED, remote: true });
    const got = await f.conn.acceptExtensionStream();
    await got.stream.write(bytes(1, 2));
    await got.stream.closeWrite();
    expect(await first.read()).toEqual(bytes(1, 2));
  });

  test("a guest without a share has no extension streams", async () => {
    const f = await connect(false);
    expect(code(() => f.conn.openExtensionStream(20))).toBe("not-extension");
    await expect(f.conn.acceptExtensionStream()).rejects.toMatchObject({ code: "not-extension" });
    await expect(openServiceStream(f.node, 20).read()).rejects.toMatchObject({
      code: CODE_REFUSED,
      remote: true,
    });
  });
});
