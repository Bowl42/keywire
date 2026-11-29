import { expect, inject, test } from "vitest";
import { Client } from "./client.ts";
import { dial, openExtensionStream, openServiceStream, serveExtension } from "./conn.ts";
import { type Extension, extensionLink } from "./extension.ts";
import { CODE_REFUSED } from "./mux/frame.ts";
import type { Stream } from "./mux/stream.ts";
import { importKeypair } from "./noise/import.ts";
import { fromHex } from "./noise/testutil.ts";
import { Roster } from "./roster/state.ts";

const echo = inject("echo");

test("extensions claim services 16 to 255, once a connection", async () => {
  const conn = await dial(echo.url, {
    app: "interop",
    network: fromHex(echo.network),
    keypair: await importKeypair(fromHex(echo.clientPkcs8), fromHex(echo.clientPublic)),
    remote: fromHex(echo.key),
    credentials: echo.clientCredentials.split(",").map(fromHex),
  });
  try {
    for (const service of [0, 1, 7, 15, 256, 16.5])
      expect(() => serveExtension(conn, service, () => {}), `${service}`).toThrow(RangeError);
    expect(() => openExtensionStream(conn, 16)).toThrow(/no extension/);
    const code = (f: () => unknown) => {
      try {
        f();
      } catch (e) {
        return (e as { code?: string }).code;
      }
    };
    expect(code(() => openExtensionStream(conn, 16))).toBe("not-extension");
    // An extension's stream to a peer not admitted, as Go's
    // OpenExtensionStream.
    const unadmitted = extensionLink(conn, { service: 16, serve: () => {} }, true, () => undefined);
    expect(code(() => unadmitted.openStream())).toBe("not-extension");
    for (const service of [16, 255]) serveExtension(conn, service, (stream) => stream.reset(0));
    expect(() => serveExtension(conn, 16, () => {})).toThrow(/claimed twice/);
    expect(() => openExtensionStream(conn, 3)).toThrow(RangeError);
    expect(() => openExtensionStream(conn, 256)).toThrow(RangeError);
    openExtensionStream(conn, 16).reset(0);
    // The peer claims only service 16 (State): a stream of another extension
    // service is refused.
    for (const service of [17, 200, 255])
      await expect(openServiceStream(conn, service).read(), `${service}`).rejects.toMatchObject({
        code: CODE_REFUSED,
        remote: true,
      });
  } finally {
    conn.close();
  }
});

test("a Client takes extensions of services 16 to 255, one each, attached to its key", async () => {
  const keypair = await importKeypair(fromHex(echo.clientPkcs8), fromHex(echo.clientPublic));
  const network = fromHex(echo.network);
  const client = (extensions: Extension[]) =>
    new Client({
      app: "interop",
      network,
      keypair,
      roster: Roster.open(network, [], Date.now()),
      events: null,
      passive: true,
      extensions,
    });
  const serve = (_: unknown, stream: Stream) => stream.reset(0);
  for (const service of [0, 15, 256, 16.5])
    expect(() => client([{ service, serve }]), `${service}`).toThrow(RangeError);
  expect(() =>
    client([
      { service: 16, serve },
      { service: 16, serve },
    ]),
  ).toThrow(/claimed twice/);
  expect(() => client([{ service: 16 } as unknown as Extension])).toThrow(/needs serve/);
  let attached: Uint8Array | undefined;
  client([{ service: 17, serve, attach: ({ self }) => (attached = self) }]).close();
  expect(attached).toEqual(keypair.publicKey);
  expect(() =>
    client([
      {
        service: 17,
        serve,
        attach: () => {
          throw new Error("not mine");
        },
      },
    ]),
  ).toThrow(/not mine/);
});
