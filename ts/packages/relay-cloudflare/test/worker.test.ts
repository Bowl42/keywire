import { request } from "node:http";
import { type Bytes, dialGuestRelay, importKeypair, type Stream } from "@openvandra/keywire";
import { dialRelay, dialViaRelay } from "@openvandra/keywire/dial";
import { nearby, reach } from "@openvandra/keywire/discovery";
import { SUBPROTOCOL } from "@openvandra/keywire/relay-server";
import * as legacy from "keywire-legacy";
import { dialRelay as legacyRelay, dialViaRelay as legacyVia } from "keywire-legacy/dial";
import { afterAll, expect, inject, test } from "vitest";
import { startWorker } from "./start-worker.ts";

// INTEROP_APP is the application keywire-peer runs as.
const INTEROP_APP = "interop";

const world = inject("worker");
const [home, away] = world.peers as [(typeof world.peers)[0], (typeof world.peers)[0]];
const fromHex = (s: string): Bytes => Uint8Array.from(s.match(/../g) ?? [], (b) => parseInt(b, 16));
const http = world.url.replace(/^ws/, "http");
const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

async function readAll(st: Pick<Stream, "read">): Promise<number[]> {
  const out: number[] = [];
  for (let c = await st.read(); c; c = await st.read()) out.push(...c);
  return out;
}

async function echo(st: Pick<Stream, "read" | "write" | "closeWrite">, size: number) {
  const payload = new Uint8Array(size).map((_, i) => i * 7);
  const sent = st.write(payload).then(() => st.closeWrite());
  expect(new Uint8Array(await readAll(st))).toEqual(payload);
  await sent;
}

test("carries a member's encrypted connection to a Go Node registered at it", async () => {
  const network = fromHex(home.network);
  const keypair = await importKeypair(fromHex(world.clientPkcs8), fromHex(world.clientPublic));
  const credentials = home.clientCredentials.split(",").map(fromHex);
  const relay = await dialRelay(world.url, { network, keypair, credentials });
  try {
    const conn = await dialViaRelay(relay, fromHex(home.forwardNode), {
      app: INTEROP_APP,
      network,
      keypair,
      remote: fromHex(home.forwardKey),
      credentials,
    });
    await echo(conn.openStream(), 300_000);
    conn.close();
    await expect(
      dialViaRelay(relay, fromHex(away.forwardNode), {
        app: INTEROP_APP,
        network,
        keypair,
        remote: fromHex(away.forwardKey),
      }),
    ).rejects.toMatchObject({ code: "unreachable" });
  } finally {
    relay.close();
  }
});

test("carries a member to a Go Node after the Relay left memory while idle", {
  timeout: 40_000,
}, async () => {
  // The runtime moves an object whose sockets are idle out of memory after
  // ten seconds; the Node's next ping, or this dial, brings it back.
  await new Promise((resolve) => setTimeout(resolve, 12_000));
  const network = fromHex(home.network);
  const keypair = await importKeypair(fromHex(world.clientPkcs8), fromHex(world.clientPublic));
  const credentials = home.clientCredentials.split(",").map(fromHex);
  const relay = await dialRelay(world.url, { network, keypair, credentials });
  try {
    const conn = await dialViaRelay(relay, fromHex(home.forwardNode), {
      app: INTEROP_APP,
      network,
      keypair,
      remote: fromHex(home.forwardKey),
      credentials,
    });
    await echo(conn.openStream(), 1_000);
    conn.close();
  } finally {
    relay.close();
  }
});

test("lets an anonymous guest with its share reach only the Go Node that signed it", async () => {
  const conn = await dialGuestRelay(world.url, {
    app: INTEROP_APP,
    network: fromHex(away.network),
    keypair: await importKeypair(fromHex(world.guestPkcs8), fromHex(world.guestPublic)),
    remote: fromHex(away.forwardKey),
    anonymous: true,
    token: fromHex(away.guestShare),
  });
  try {
    await echo(conn.openStream(), 100_000);
  } finally {
    conn.close();
  }
});

const unserved = await startWorker({ NETWORKS: "11".repeat(32) });
const misconfigured = await startWorker({ NETWORKS: `${"11".repeat(32)}, ${"22".repeat(32)}` });
afterAll(() => Promise.all([unserved.harness.close(), misconfigured.harness.close()]));

test("answers health checks naming no Network, and without discovery serves no other request", async () => {
  const health = await fetch(`${http}healthz`);
  expect(health.status).toBe(200);
  expect(health.headers.get("Cache-Control")).toBe("no-store");
  expect(await health.json()).toEqual({ ok: true });
  for (const [method, path] of [
    ["GET", "nearby"],
    ["POST", "reach"],
    ["OPTIONS", "reach"],
  ] as const) {
    const res = await fetch(`${unserved.url.replace(/^ws/, "http")}${path}`, { method });
    expect(res.status, `${method} /${path}`).toBe(400);
    await res.body?.cancel();
  }
});

test("serving discovery, lists a Go Node of any Network to the Go client and this one", async () => {
  // The Go Publisher gave its listing, the Network's name proof among it,
  // to the Network's object, which put it in the one directory.
  expect(home.listedKey).toMatch(/^[0-9a-f]{64}$/);
  expect(home.listedReach).toBe(home.listedKey);
  expect(home.listedNearby?.split(",")).toContain(`${home.listedKey}/Interop home/listed`);
  const near = await nearby(world.url);
  const listed = near.find((n) => toHex(n.key) === home.listedKey);
  expect(listed?.networkName).toBe("Interop home");
  expect(toHex(listed!.network)).toBe(home.listedNetwork);
  expect(new TextDecoder().decode(listed!.info)).toBe("listed");
  expect(toHex((await reach(world.url, home.listedCode!))!.key)).toBe(home.listedKey);
  expect(await reach(world.url, home.listedCode === "22222222" ? "33333333" : "22222222")).toBe(
    undefined,
  );
  const res = await fetch(`${http}nearby`, { method: "OPTIONS" });
  expect([res.status, res.headers.get("Access-Control-Allow-Methods")]).toEqual([204, "GET"]);
});

// upgradeStatus asks url to upgrade to the relay's WebSocket and returns
// the status it answers.
function upgradeStatus(url: string, subprotocol = SUBPROTOCOL): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = request(url.replace(/^ws/, "http"), {
      headers: {
        Connection: "Upgrade",
        Upgrade: "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": "a2V5d2lyZSByZWxheSB0cw==",
        "Sec-WebSocket-Protocol": subprotocol,
      },
    });
    req.on("response", (res) => {
      res.resume();
      resolve(res.statusCode ?? 0);
    });
    req.on("upgrade", (res, socket) => {
      socket.destroy();
      resolve(res.statusCode ?? 0);
    });
    req.on("error", reject);
    req.end();
  });
}

test("refuses before upgrading a dial naming no Network or one not served", async () => {
  expect(await upgradeStatus(`${world.url}relay/`)).toBe(400);
  expect(await upgradeStatus(`${unserved.url}${"22".repeat(32)}`)).toBe(403);
  expect(await upgradeStatus(`${unserved.url}${"11".repeat(32)}`)).toBe(101);
  // Network ids are lowercase and end the path, as devices write them.
  expect(await upgradeStatus(`${unserved.url}${"AA".repeat(32)}`)).toBe(400);
  expect(await upgradeStatus(`${unserved.url}${"11".repeat(32)}/`)).toBe(400);
  expect((await fetch(`${http}healthz`)).status).toBe(200);
});

test("serves nothing while its variables are not ones it can take", async () => {
  const health = await fetch(`${misconfigured.url.replace(/^ws/, "http")}healthz`);
  expect(health.status).toBe(500);
  expect(await health.text()).toMatch(/NETWORKS/);
  expect(await upgradeStatus(`${misconfigured.url}${"11".repeat(32)}`)).toBe(500);
});

test("takes discovery's variables only as discovery takes them, and with it", async () => {
  for (const vars of [
    { DISCOVERY: "yes" },
    { DISCOVERY_PAGE: "https://pair.example/" },
    { DISCOVERY: "on", DISCOVERY_PAGE: "ws://pair.example/" },
    { DISCOVERY_ORIGINS: "https://app.example" },
    { DISCOVERY_SAME_NETWORK: "private" },
    { DISCOVERY: "on", DISCOVERY_ORIGINS: "https://app.example/" },
    { DISCOVERY: "on", DISCOVERY_ORIGINS: "*" },
    { DISCOVERY: "on", DISCOVERY_SAME_NETWORK: "subnet" },
  ]) {
    const w = await startWorker(vars);
    try {
      const health = await fetch(`${w.url.replace(/^ws/, "http")}healthz`);
      expect(health.status, JSON.stringify(vars)).toBe(500);
      expect(await health.text()).toMatch(/DISCOVERY/);
    } finally {
      await w.harness.close();
    }
  }
});

test("answers no handshake naming another Network than its URL", async () => {
  const ws = new WebSocket(`${world.url}${home.network}`, SUBPROTOCOL);
  ws.binaryType = "arraybuffer";
  await new Promise((resolve, reject) => {
    ws.onopen = resolve;
    ws.onerror = reject;
  });
  const received: unknown[] = [];
  ws.onmessage = (e) => received.push(e.data);
  const closed = new Promise((resolve) => (ws.onclose = resolve));
  // version, pattern and another Network's id, then an XX first message.
  ws.send(Uint8Array.of(1, 4, ...fromHex(away.network), ...new Uint8Array(32)));
  await closed;
  expect(received).toEqual([]);
});

test("admits only records signed under its DOMAIN, and serves nothing under one keywire refuses", async () => {
  const network = fromHex(home.network);
  const keypair = await importKeypair(fromHex(world.clientPkcs8), fromHex(world.clientPublic));
  const credentials = home.clientCredentials.split(",").map(fromHex);
  // No Node is registered at these Workers: an admitted member is told the
  // Node is unreachable; one not admitted loses the session instead.
  const outcome = async (vars: Record<string, string>) => {
    const w = await startWorker(vars);
    try {
      const relay = await dialRelay(w.url, { network, keypair, credentials });
      try {
        return await dialViaRelay(relay, fromHex(home.forwardNode), {
          app: INTEROP_APP,
          network,
          keypair,
          remote: fromHex(home.forwardKey),
          credentials,
        }).then(
          () => "connected",
          (e: { code?: string }) => e.code,
        );
      } finally {
        relay.close();
      }
    } catch (e) {
      return (e as { code?: string }).code ?? "failed";
    } finally {
      await w.harness.close();
    }
  };
  expect(await outcome({ DOMAIN: "keywire" })).toBe("unreachable");
  expect(await outcome({ DOMAIN: "other" })).not.toBe("unreachable");
  const refused = await startWorker({ DOMAIN: "two words" });
  try {
    const health = await fetch(`${refused.url.replace(/^ws/, "http")}healthz`);
    expect(health.status).toBe(500);
    expect(await health.text()).toMatch(/domain/);
  } finally {
    await refused.harness.close();
  }
});

test("closes a client of another keywire version as incompatible", async () => {
  const other = new WebSocket(`${world.url}${home.network}`, ["other.v1", "keywire.v2"]);
  const closed = new Promise<CloseEvent>((resolve) => (other.onclose = resolve));
  await new Promise((resolve, reject) => {
    other.onopen = resolve;
    other.onerror = reject;
  });
  expect(other.protocol).toBe("keywire.v2");
  const event = await closed;
  expect([event.code, event.reason]).toEqual([4002, "incompatible version"]);
  // Offering no keywire version, it is refused before upgrading.
  expect(await upgradeStatus(`${world.url}${home.network}`, "other.v1")).toBe(400);
});

test("published 0.6.1 members and anonymous guests cross the packaged Worker to a five-relay Node", async () => {
  const network = fromHex(home.network);
  const keypair = await legacy.importKeypair(
    fromHex(world.clientPkcs8),
    fromHex(world.clientPublic),
  );
  const credentials = home.clientCredentials.split(",").map(fromHex);
  const relay = await legacyRelay(world.url, { network, keypair, credentials });
  try {
    const conn = await legacyVia(relay, fromHex(home.forwardNode), {
      app: INTEROP_APP,
      network,
      keypair,
      remote: fromHex(home.forwardKey),
      credentials,
    });
    try {
      await echo(conn.openStream(), 4096);
    } finally {
      conn.close();
    }
  } finally {
    relay.close();
  }
  const guest = await legacy.dialGuestRelay(world.url, {
    app: INTEROP_APP,
    network,
    keypair: await legacy.importKeypair(fromHex(world.guestPkcs8), fromHex(world.guestPublic)),
    remote: fromHex(home.forwardKey),
    anonymous: true,
    token: fromHex(home.guestShare),
  });
  try {
    await echo(guest.openStream(), 4096);
  } finally {
    guest.close();
  }
});
