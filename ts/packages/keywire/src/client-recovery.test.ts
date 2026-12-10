import { expect, inject, test } from "vitest";
import { Client } from "./client.ts";
import { defaultLimits, dial } from "./conn.ts";
import { importKeypair } from "./index.ts";
import { fromHex } from "./noise/testutil.ts";
import { Roster } from "./roster/state.ts";
import { State } from "./state/state.ts";

// A byte-dropping TCP proxy leaves WebSocket open/close and Noise framing
// untouched. Node modules are loaded only in the Node test environment.
test.skipIf(typeof window !== "undefined")(
  "a silent path loss redials after failed attempts and flushes queued state commands",
  async () => {
    const { createServer, connect } = await import("node:net");
    const { Transform } = await import("node:stream");
    const echo = inject("echo");
    const target = new URL(echo.url);
    const sockets = new Set<import("node:net").Socket>();
    let dropping = false;
    let attempts = 0;
    const proxy = createServer((local) => {
      if (sockets.size >= 16) {
        local.destroy();
        return;
      }
      attempts++;
      const upstream = connect(Number(target.port), target.hostname);
      for (const socket of [local, upstream]) {
        sockets.add(socket);
        socket.on("error", () => {
          local.destroy();
          upstream.destroy();
        });
        socket.on("close", () => {
          sockets.delete(socket);
          local.destroy();
          upstream.destroy();
        });
      }
      const forward = () =>
        new Transform({
          transform(chunk, _encoding, done) {
            done(null, dropping ? undefined : chunk);
          },
        });
      local.pipe(forward()).pipe(upstream);
      upstream.pipe(forward()).pipe(local);
    });
    await new Promise<void>((resolve) => proxy.listen(0, "127.0.0.1", resolve));
    const address = proxy.address() as import("node:net").AddressInfo;
    const url = `ws://127.0.0.1:${address.port}${target.pathname}`;
    const network = fromHex(echo.network);
    const key = fromHex(echo.key);
    const roster = Roster.open(network, echo.clientCredentials.split(",").map(fromHex), Date.now());
    const owners = roster.owners.bind(roster);
    roster.owners = () => owners().filter((o) => o.noiseKey.every((b, i) => b === key[i]));
    const state = await State.open({ collections: [] });
    const client = new Client({
      app: "interop",
      network,
      keypair: await importKeypair(fromHex(echo.clientPkcs8), fromHex(echo.clientPublic)),
      roster,
      extensions: [state.extension()],
      events: null,
      retryMinMs: 10,
      retryMaxMs: 100,
      limits: { ...defaultLimits, keepAliveMs: 100, idleTimeoutMs: 500, handshakeTimeoutMs: 300 },
      dialers: { direct: (_url, options) => dial(url, options) },
    });
    const remote = state.node(key);
    try {
      await client.connect(url, key);
      await client.syncRoster(key);
      const collection = `coll-${crypto.randomUUID()}`;
      const mirror = remote.mirror(collection);
      await expect
        .poll(() => remote.state === "connected" && mirror.synced, { timeout: 5000 })
        .toBe(true);
      dropping = true;
      await expect.poll(() => remote.state, { timeout: 3000 }).toBe("waiting");
      const command = remote.command("put", new TextEncoder().encode(`${collection}\0a\0after`));
      await expect
        .poll(() => client.reaching().some((p) => p.failures > 0), { timeout: 3000 })
        .toBe(true);
      dropping = false;
      expect(await command).toEqual({ accepted: true, result: new Uint8Array() });
      await expect.poll(() => new TextDecoder().decode(mirror.get("a")?.data)).toBe("after");
      expect(remote.state).toBe("connected");
      expect(attempts).toBeGreaterThan(2);
      expect(
        new TextDecoder().decode(await remote.query("upper", new TextEncoder().encode("ok"))),
      ).toBe("OK");
    } finally {
      client.close();
      await state.close();
      for (const socket of sockets) socket.destroy();
      await new Promise<void>((resolve) => proxy.close(() => resolve()));
    }
  },
  15_000,
);
