// The lookups of a relay's discovery, as Go's discovery HTTP tests check
// them.
import { afterEach, expect, test, vi } from "vitest";
import answers from "../../../../../../testdata/vectors/discovery/answers.json";
import bodies from "../../../../../../testdata/vectors/discovery/reach-bodies.json";
import { MAX_ANSWER } from "../../discovery/index.ts";
import { type Cleanup, world } from "../test-relay.ts";
import { type DiscoveryNode, MAX_NEARBY, MemoryDiscoveryDirectory } from "./directory.ts";
import { nodesJSON, reachBody } from "./http.ts";
import { DiscoveryStatus, MAX_INFO } from "./listing.ts";
import { defaultDiscoveryLimits } from "./options.ts";
import { DiscoveryService } from "./service.ts";
import { Clock, discoveryFixture, list, request, TEST_LIMITS } from "./test-discovery.ts";

const cleanup: Cleanup = [];
afterEach(() => {
  for (const c of cleanup.splice(0).reverse()) c.close();
  vi.restoreAllMocks();
});

const fromHex = (s: string) => Uint8Array.from(s.match(/../g) ?? [], (b) => parseInt(b, 16));
const defaults = defaultDiscoveryLimits();

test("reach bodies follow the shared vectors", () => {
  for (const c of bodies.valid) expect(reachBody(fromHex(c.hex)), c.hex).toBe(c.code);
  for (const c of bodies.invalid) expect(reachBody(fromHex(c.hex)), c.why).toBeUndefined();
});

test("the endpoints answer, with CORS for a listed origin only", async () => {
  const f = await discoveryFixture(cleanup, { origins: ["https://app.example"] });
  let res = await f.ask("GET", "/nearby", { headers: { Origin: "https://app.example" } });
  expect(res.status).toBe(200);
  expect(res.headers.get("Access-Control-Allow-Origin")).toBe("https://app.example");
  expect(res.headers.get("Vary")).toBe("Origin");
  expect(res.headers.get("Content-Type")).toBe("application/json");
  expect(res.headers.get("Cache-Control")).toBe("no-store");
  expect(await res.text()).toBe("[]");
  for (const origin of [
    "https://other.example",
    "https://app.example/",
    "HTTPS://APP.EXAMPLE",
    "null",
  ]) {
    res = await f.ask("GET", "/nearby", { headers: { Origin: origin } });
    expect(res.headers.get("Access-Control-Allow-Origin"), origin).toBeNull();
    await res.body?.cancel();
  }
  res = await f.ask("OPTIONS", "/reach", { headers: { Origin: "https://app.example" } });
  expect(res.status).toBe(204);
  expect(res.headers.get("Access-Control-Allow-Methods")).toBe("POST");
  expect(res.headers.get("Access-Control-Allow-Headers")).toBe("Content-Type");
  expect(res.headers.get("Access-Control-Allow-Origin")).toBe("https://app.example");
  res = await f.ask("OPTIONS", "/nearby");
  expect([res.status, res.headers.get("Access-Control-Allow-Methods")]).toEqual([204, "GET"]);
  res = await f.ask("POST", "/nearby");
  expect([res.status, res.headers.get("Allow")]).toEqual([405, "GET, OPTIONS"]);
  await res.body?.cancel();
  res = await f.ask("GET", "/reach");
  expect([res.status, res.headers.get("Allow")]).toEqual([405, "POST, OPTIONS"]);
  await res.body?.cancel();
  res = await f.ask("POST", "/reach", { body: '{"code":1}' });
  expect([res.status, await res.text()]).toEqual([400, "bad request\n"]);
  expect((await f.reach("not a code")).status).toBe(404);
  res = await f.ask("POST", "/reach", { body: '{"code":"ABCD2345"}' });
  expect([res.status, await res.text()]).toEqual([404, "not found\n"]);
  // It serves its two paths alone, as they reach it.
  for (const path of ["/", "/nearby/", "/discovery/nearby", "/healthz"]) {
    res = await f.ask("GET", path);
    expect(res.status, path).toBe(404);
    await res.body?.cancel();
  }
  // A host serving them under a prefix strips it.
  const prefixed = request("GET", "/discovery/nearby");
  const stripped = { ...prefixed, url: prefixed.url.replace("/discovery", "") } as Request;
  expect((await f.d.fetch(stripped, "192.0.2.7")).status).toBe(200);
});

// watched is a body that records whether it was read.
function watched() {
  const seen = { read: false };
  const body = new ReadableStream<Uint8Array>(
    {
      pull(c) {
        seen.read = true;
        c.close();
      },
    },
    { highWaterMark: 0 },
  );
  return { seen, body };
}

test("reach tries and nearby requests are counted per address in fixed windows, before any body is read", async () => {
  const f = await discoveryFixture(cleanup);
  for (let i = 0; i < defaults.reachPerMinute; i++)
    expect((await f.reach("ABCD2345")).status, `try ${i + 1}`).toBe(404);
  // The eleventh is refused before its body is read.
  const { seen, body } = watched();
  const res = await f.ask("POST", "/reach", { body });
  expect([res.status, await res.text(), seen.read]).toEqual([429, "busy\n", false]);
  for (let i = 0; i < defaults.nearbyPerMinute; i++) await f.nearby();
  expect((await f.ask("GET", "/nearby")).status).toBe(429);
  // Another address has a count of its own.
  await f.nearby({}, "192.0.2.1");
  f.clock.add(60_000);
  await f.nearby();
  expect((await f.reach("ABCD2345")).status).toBe(404);
});

test("the window counts at most so many addresses: a new one past it is refused, a known one served", async () => {
  const f = await discoveryFixture(cleanup, { limits: { addresses: 3 } });
  for (const from of ["192.0.2.1", "192.0.2.2", "192.0.2.3"]) await f.nearby({}, from);
  expect(f.d.counted).toBe(3);
  await f.nearby({}, "192.0.2.1");
  expect((await f.ask("GET", "/nearby", {}, "192.0.2.4")).status).toBe(429);
  f.clock.add(60_000);
  await f.nearby({}, "192.0.2.4");
  expect(f.d.counted).toBe(1);
});

test("requests at once are bounded: past them, 503", async () => {
  const f = await discoveryFixture(cleanup, { limits: { requests: 2 } });
  // Two answers not yet taken hold their slots.
  const held = [await f.ask("GET", "/nearby"), await f.ask("GET", "/nearby")];
  expect(f.d.slots).toBe(2);
  const res = await f.ask("GET", "/nearby");
  expect([res.status, await res.text()]).toEqual([503, "busy\n"]);
  expect(await held[0]!.text()).toBe("[]");
  expect(f.d.slots).toBe(1);
  expect((await f.ask("GET", "/nearby")).status).toBe(200);
  // A preflight takes a slot only while it is answered.
  await held[1]!.body?.cancel();
  expect(f.d.slots).toBe(1);
});

test("an answer the host does not take is cut at the write deadline, and its slot freed, whatever it is", async () => {
  const f = await discoveryFixture(cleanup, { limits: { writeTimeoutMs: 100, requests: 1 } });
  for (const [method, path, body] of [
    ["GET", "/nearby", undefined],
    ["PUT", "/nearby", undefined],
    ["POST", "/reach", '{"code":"ABCD2345"}'],
  ] as const) {
    const res = await f.ask(method, path, body ? { body } : {});
    expect(f.d.slots, `${method} ${path}`).toBe(1);
    await vi.waitFor(() => expect(f.d.slots).toBe(0), { timeout: 2_000 });
    await expect(res.text()).rejects.toThrow();
  }
});

test("a body that does not come in time, or is too long, is a bad request", async () => {
  const f = await discoveryFixture(cleanup);
  const start = Date.now();
  const stalled = new ReadableStream<Uint8Array>({
    start(c) {
      c.enqueue(new TextEncoder().encode('{"code"'));
    },
  });
  let res = await f.ask("POST", "/reach", { body: stalled });
  expect([res.status, await res.text()]).toEqual([400, "bad request\n"]);
  expect(Date.now() - start).toBeLessThan(4 * TEST_LIMITS.bodyTimeoutMs + 1_000);
  res = await f.ask("POST", "/reach", { body: `{"code":"${"A".repeat(250)}"}` });
  expect(res.status).toBe(400);
  await res.body?.cancel();
});

test("behind a trusted proxy a request without a valid header is refused before it is counted, and a Node's dial resolves alike", async () => {
  const w = await world();
  const client = { "X-Client-IP": "198.51.100.7" };
  const f = await discoveryFixture(cleanup, {
    clientIPHeader: "X-Client-IP",
    trustedProxies: ["127.0.0.0/8", "::1"],
  });
  const a = await f.node(w.remote, w.nodeCredentials, w.network, "127.0.0.1", client);
  expect(await list(a, { nearby: true })).toBe(DiscoveryStatus.OK);
  expect(await f.nearby(client)).toHaveLength(1);
  expect(await f.nearby({ "X-Client-IP": "198.51.100.8" })).toHaveLength(0);
  // The Node's own address, asked directly, is another client.
  expect(await f.nearby({}, "198.51.100.7")).toHaveLength(1);
  let res = await f.ask("GET", "/nearby");
  expect([res.status, await res.text()]).toEqual([400, "bad request\n"]);
  res = await f.ask("GET", "/nearby", { headers: { "X-Client-IP": "198.51.100.7, 198.51.100.8" } });
  expect(res.status).toBe(400);
  await res.body?.cancel();
  expect(f.d.counted).toBe(2);
  // A Node registering without an address is never listed.
  const b = await f.node(w.second, w.secondCredentials, w.network, "127.0.0.1");
  expect(await list(b, { nearby: true })).toBe(DiscoveryStatus.OK);
  expect(
    f.relay.node(
      w.network.reduce((s, x) => s + x.toString(16).padStart(2, "0"), ""),
      "0c".repeat(16),
    )?.registration?.from,
  ).toBe("");
  for (const headers of [client, { "X-Client-IP": "127.0.0.1" }])
    expect((await f.nearby(headers)).map((n) => n.name)).toEqual(
      headers === client ? ["Synthetic Node"] : [],
    );
});

test("the operator's limits are options: the service counts by its own", async () => {
  const f = await discoveryFixture(cleanup, { limits: { reachPerMinute: 2, nearbyPerMinute: 1 } });
  for (let i = 0; i < 2; i++) expect((await f.reach("ABCD2345")).status).toBe(404);
  expect((await f.reach("ABCD2345")).status).toBe(429);
  await f.nearby();
  expect((await f.ask("GET", "/nearby")).status).toBe(429);
});

// fullNodes are MAX_NEARBY Nodes with every field at its bound, the names of
// characters JSON escapes, or HTML escaping would.
function fullNodes(): DiscoveryNode[] {
  const names = ['"'.repeat(64), "\\".repeat(64), "<".repeat(64), "&>".repeat(32)];
  return Array.from({ length: MAX_NEARBY }, (_, i) => ({
    network: "ab".repeat(32),
    node: "cd".repeat(16),
    key: "ef".repeat(32),
    name: names[i % names.length]!,
    networkName: names[(i + 1) % names.length]!,
    info: new Uint8Array(MAX_INFO).fill(0xff),
  }));
}

test("the largest nearby answer is written byte for byte as a Go relay writes it, within the bound", () => {
  const body = nodesJSON(fullNodes());
  expect(body).toBe(answers.answer);
  expect(new TextEncoder().encode(body).length).toBeLessThanOrEqual(MAX_ANSWER);
  // U+2028 and U+2029 are escaped as Go's encoder escapes them.
  const line = nodesJSON([{ ...fullNodes()[0]!, name: "a b " }]);
  expect(line).toContain('"name":"a\\u2028b\\u2029"');
});

test("nearby lists at most 16 Nodes, the most recently registered first", async () => {
  const directory = new MemoryDiscoveryDirectory();
  for (let i = 0; i < 20; i++)
    directory.putNow(
      `s${i}`,
      {
        network: "ab".repeat(32),
        node: i.toString(16).padStart(32, "0"),
        key: "ef".repeat(32),
        name: `Synthetic ${i}`,
        networkName: "",
        info: new Uint8Array(0),
        from: i === 19 ? "192.0.2.1" : "127.0.0.1",
        since: i,
        nearby: i !== 18,
        reach: "",
        reachUntil: 0,
      },
      0,
    );
  const got = directory.nearbyNow("127.0.0.1", "address");
  expect(got.map((n) => n.name)).toEqual(
    Array.from({ length: 16 }, (_, i) => `Synthetic ${17 - i}`),
  );
});

test("a code that expires while its request's body is read is not found: the time is taken after the body", async () => {
  const clock = new Clock();
  const directory = new MemoryDiscoveryDirectory();
  const d = new DiscoveryService({ directory, now: clock.now, limits: TEST_LIMITS });
  directory.putNow(
    "s",
    {
      network: "ab".repeat(32),
      node: "cd".repeat(16),
      key: "ef".repeat(32),
      name: "Synthetic",
      networkName: "",
      info: new Uint8Array(0),
      from: "",
      since: 0,
      nearby: false,
      reach: "ABCD2345",
      reachUntil: clock.now() + 60_000,
    },
    clock.now(),
  );
  // Before it expires, the code is found.
  const res = await d.fetch(
    request("POST", "/reach", { body: '{"code":"abcd 2345"}' }),
    "192.0.2.7",
  );
  expect(res.status).toBe(200);
  expect(JSON.parse(await res.text()).name).toBe("Synthetic");
  const release = Promise.withResolvers<void>();
  const reading = Promise.withResolvers<void>();
  const body = new ReadableStream<Uint8Array>(
    {
      async pull(c) {
        reading.resolve();
        await release.promise;
        c.enqueue(new TextEncoder().encode('{"code":"ABCD2345"}'));
        c.close();
      },
    },
    { highWaterMark: 0 },
  );
  const answered = d.fetch(request("POST", "/reach", { body }), "192.0.2.7");
  await reading.promise;
  clock.add(60_000);
  release.resolve();
  expect((await answered).status).toBe(404);
});
