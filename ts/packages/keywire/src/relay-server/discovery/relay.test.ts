// The listing side of a relay's discovery, as Go's discovery relay tests
// check it.
import { afterEach, expect, test, vi } from "vitest";
import { openServiceStream } from "../../conn.ts";
import { DiscoveryResultSchema } from "../../gen/keywire/discovery/v1/discovery_pb.ts";
import { RecordKind } from "../../gen/keywire/v1/roster_pb.ts";
import { record } from "../../guest/test-fixture.ts";
import { maxEnvelopeSize, minEnvelopeSize } from "../../roster/limits.ts";
import { decodeClosed } from "../../strict-proto.ts";
import { DISCOVERY_SERVICE } from "../service.ts";
import { type Cleanup, world } from "../test-relay.ts";
import { MemoryDiscoveryDirectory } from "./directory.ts";
import { base64url } from "./http.ts";
import {
  DiscoveryStatus,
  decodeListing,
  encodeResult,
  FrameInvalid,
  frame,
  MAX_INFO,
  MAX_LISTING,
  MAX_NAME_RECORDS,
  MAX_REACH_TTL_MS,
  MAX_RESULT,
  readFrame,
} from "./listing.ts";
import { DiscoveryService } from "./service.ts";
import {
  discoveryFixture,
  encodeListing,
  hex,
  list,
  result,
  send,
  TEST_LIMITS,
} from "./test-discovery.ts";

const cleanup: Cleanup = [];
afterEach(() => {
  for (const c of cleanup.splice(0).reverse()) c.close();
  vi.restoreAllMocks();
});

const filled = (n: number, v = 7) => new Uint8Array(n).fill(v);

test("a listing is found by its code and nearby; replaced, withdrawn, expired or ended with its session, it is not", async () => {
  const w = await world();
  const f = await discoveryFixture(cleanup);
  const a = await f.node(w.remote, w.nodeCredentials, w.network);
  expect(await f.nearby()).toEqual([]);
  expect(
    await list(a, {
      nearby: true,
      reach: "ABCD2345",
      reachTtlMs: 60_000,
      info: Uint8Array.of(1, 2, 3),
    }),
  ).toBe(DiscoveryStatus.OK);
  const near = await f.nearby();
  expect(near).toEqual([
    {
      network: hex(w.network),
      node: hex(w.nodeId),
      key: hex(w.remote.publicKey),
      name: "Synthetic Node",
      networkName: "",
      info: base64url(Uint8Array.of(1, 2, 3)),
    },
  ]);
  expect(await f.reach("abcd-2345")).toEqual({ status: 200, node: near[0] });
  // Replaced: the old code is gone, and nearby is off.
  expect(await list(a, { reach: "WXYZ2345", reachTtlMs: 60_000 })).toBe(DiscoveryStatus.OK);
  expect((await f.reach("ABCD2345")).status).toBe(404);
  expect(await f.nearby()).toEqual([]);
  expect((await f.reach("WXYZ2345")).status).toBe(200);
  // Expired.
  f.clock.add(60_000);
  expect((await f.reach("WXYZ2345")).status).toBe(404);
  // Withdrawn.
  f.clock.add(60_000);
  expect(await list(a, { reach: "MNPQ2345", reachTtlMs: 60_000, nearby: true })).toBe(
    DiscoveryStatus.OK,
  );
  expect(await list(a, {})).toBe(DiscoveryStatus.OK);
  expect((await f.reach("MNPQ2345")).status).toBe(404);
  expect(await f.nearby()).toEqual([]);
  // Ended with its session.
  expect(await list(a, { reach: "MNPQ2345", reachTtlMs: 60_000, nearby: true })).toBe(
    DiscoveryStatus.OK,
  );
  a.close();
  await vi.waitFor(async () => expect((await f.reach("MNPQ2345")).status).toBe(404));
  expect(await f.nearby()).toEqual([]);
});

test("name records are verified with the session's credentials and give the name; others are refused, the listing in force staying", async () => {
  const w = await world();
  const f = await discoveryFixture(cleanup);
  const a = await f.node(w.remote, w.nodeCredentials, w.network);
  const proof = record(w.network, w.signer, { kind: RecordKind.NETWORK, name: "Synthetic home" });
  expect(await list(a, { nearby: true, nameRecords: [proof] })).toBe(DiscoveryStatus.OK);
  expect((await f.nearby()).map((n) => n.networkName)).toEqual(["Synthetic home"]);
  const foreign = record(w.guestNetwork, w.guestSigner, {
    kind: RecordKind.NETWORK,
    name: "Elsewhere",
  });
  const tampered = proof.slice();
  tampered[tampered.length - 1]! ^= 1;
  for (const [why, records] of [
    ["another Network's", [foreign]],
    ["tampered", [tampered]],
    ["garbage", [filled(minEnvelopeSize, 1)]],
    ["credentials only", w.nodeCredentials],
  ] as const)
    expect(await list(a, { nameRecords: [...records] }), why).toBe(DiscoveryStatus.INVALID);
  expect((await f.nearby()).map((n) => n.networkName)).toEqual(["Synthetic home"]);
});

test("malformed, oversized, trailing and short listings are answered INVALID, the listing in force staying", async () => {
  const w = await world();
  const f = await discoveryFixture(cleanup);
  const a = await f.node(w.remote, w.nodeCredentials, w.network);
  expect(await list(a, { reach: "ABCD2345", reachTtlMs: MAX_REACH_TTL_MS })).toBe(
    DiscoveryStatus.OK,
  );
  const good = encodeListing({ nearby: true });
  const long = new Uint8Array(4);
  new DataView(long.buffer).setUint32(0, MAX_LISTING + 1);
  const cases: [string, Uint8Array<ArrayBuffer>][] = [
    ["oversized", long],
    ["trailing", Uint8Array.of(...frame(good), 0)],
    ["malformed", frame(Uint8Array.of(0xff, 0xff))],
    ["bad reach", frame(encodeListing({ reach: "abcd2345", reachTtlMs: 60_000 }))],
    ["short", frame(good).subarray(0, 4)],
    ["two frames", Uint8Array.of(...frame(good), ...frame(good))],
    ["nothing", new Uint8Array(0)],
  ];
  for (const [why, raw] of cases) {
    f.clock.add(60_000); // Past the six-a-minute bound.
    expect(await send(a, raw), why).toBe(DiscoveryStatus.INVALID);
  }
  expect((await f.reach("ABCD2345")).status).toBe(200);
  expect(await f.nearby()).toEqual([]);
});

test("a sender that stalls is answered INVALID when the listing timeout passes", async () => {
  const w = await world();
  const f = await discoveryFixture(cleanup);
  const a = await f.node(w.remote, w.nodeCredentials, w.network);
  const st = openServiceStream(a, DISCOVERY_SERVICE);
  await st.write(Uint8Array.of(0, 0));
  const start = Date.now();
  expect(await result(st)).toBe(DiscoveryStatus.INVALID);
  const took = Date.now() - start;
  expect(took).toBeGreaterThanOrEqual(TEST_LIMITS.listingTimeoutMs / 2);
  expect(took).toBeLessThan(4 * TEST_LIMITS.listingTimeoutMs);
});

test("one listing stream at a time per session, and six a minute: past either, BUSY before the listing is read", async () => {
  const w = await world();
  const f = await discoveryFixture(cleanup, { limits: { listingTimeoutMs: 10_000 } });
  const a = await f.node(w.remote, w.nodeCredentials, w.network);
  const first = openServiceStream(a, DISCOVERY_SERVICE);
  await first.write(Uint8Array.of(0));
  // The first stream holds the session's slot while it stalls; the
  // service byte may take a moment.
  await vi.waitFor(async () => {
    f.clock.add(0);
    expect(await list(a, { nearby: true })).toBe(DiscoveryStatus.BUSY);
  });
  first.reset(0);
  f.clock.add(60_000);
  await vi.waitFor(async () => expect(await list(a, { nearby: true })).toBe(DiscoveryStatus.OK));
  for (let i = 1; i < 6; i++)
    expect(await list(a, { nearby: i % 2 === 0 }), `listing ${i + 1}`).toBe(DiscoveryStatus.OK);
  // The seventh, even an invalid one, is BUSY: nothing is read.
  expect(await send(a, Uint8Array.of(0xff, 0xff, 0xff, 0xff))).toBe(DiscoveryStatus.BUSY);
  f.clock.add(60_000);
  expect(await list(a, { nearby: true })).toBe(DiscoveryStatus.OK);
});

test("a code another session holds live is a COLLISION and changes nothing; once expired it may be taken", async () => {
  const w = await world();
  const f = await discoveryFixture(cleanup);
  const a = await f.node(w.remote, w.nodeCredentials, w.network);
  const b = await f.node(w.second, w.secondCredentials, w.network);
  expect(await list(a, { reach: "ABCD2345", reachTtlMs: 60_000 })).toBe(DiscoveryStatus.OK);
  expect(await list(b, { nearby: true })).toBe(DiscoveryStatus.OK);
  expect(await list(b, { reach: "ABCD2345", reachTtlMs: 60_000 })).toBe(DiscoveryStatus.COLLISION);
  expect((await f.nearby()).map((n) => n.name)).toEqual(["Synthetic second Node"]);
  expect((await f.reach("ABCD2345")).node?.name).toBe("Synthetic Node");
  // Its own code again is no collision.
  expect(await list(a, { reach: "ABCD2345", reachTtlMs: 60_000 })).toBe(DiscoveryStatus.OK);
  f.clock.add(120_000);
  expect(await list(b, { reach: "ABCD2345", reachTtlMs: 60_000 })).toBe(DiscoveryStatus.OK);
  expect((await f.reach("ABCD2345")).node?.name).toBe("Synthetic second Node");
});

test("a Node registering again replaces its session: the old one's end leaves the new one's listing", async () => {
  const w = await world();
  const f = await discoveryFixture(cleanup);
  const a = await f.node(w.remote, w.nodeCredentials, w.network);
  expect(await list(a, { reach: "ABCD2345", reachTtlMs: 60_000 })).toBe(DiscoveryStatus.OK);
  const again = await f.node(w.remote, w.nodeCredentials, w.network);
  expect(await list(again, { nearby: true, reach: "WXYZ2345", reachTtlMs: 60_000 })).toBe(
    DiscoveryStatus.OK,
  );
  await vi.waitFor(() => expect(f.d.sessions()).toHaveLength(1));
  expect((await f.reach("ABCD2345")).status).toBe(404);
  expect((await f.reach("WXYZ2345")).node?.name).toBe("Synthetic Node");
  expect(await f.nearby()).toHaveLength(1);
});

test("a listing from a session gone while it is read is refused, one from a session unknown reset", async () => {
  const w = await world();
  const directory = new MemoryDiscoveryDirectory();
  const f = await discoveryFixture(cleanup, { directory });
  const a = await f.node(w.remote, w.nodeCredentials, w.network);
  expect(await list(a, { nearby: true })).toBe(DiscoveryStatus.OK);
  expect(directory.size).toBe(1);
  const registration = f.relay.node(hex(w.network), hex(w.nodeId))!.registration!;
  const st = openServiceStream(a, DISCOVERY_SERVICE);
  const raw = frame(encodeListing({ nearby: true, info: Uint8Array.of(9) }));
  await st.write(raw.subarray(0, 3));
  // The service byte and the first bytes reach the relay.
  await new Promise((resolve) => setTimeout(resolve, 50));
  f.d.ended(registration);
  await st.write(raw.subarray(3));
  await st.closeWrite();
  expect(await result(st)).toBe(DiscoveryStatus.INVALID);
  expect(directory.size).toBe(0);
  // A stream of a session the service no longer knows is reset.
  expect(await list(a, { nearby: true })).toBe(0);
  f.d.registered(registration);
  expect(await list(a, { nearby: true })).toBe(DiscoveryStatus.OK);
});

test("concurrent replacements leave one whole listing", async () => {
  const directory = new MemoryDiscoveryDirectory();
  const entry = (code: string) => ({
    network: "",
    node: "",
    key: "",
    name: "",
    networkName: "",
    info: new TextEncoder().encode(code),
    from: "",
    since: 0,
    nearby: false,
    reach: code,
    reachUntil: 60_000,
  });
  await Promise.all(
    Array.from({ length: 32 }, (_, i) =>
      directory.put("s", entry(["MNPQ2345", "RSTV2345"][i % 2]!), 0),
    ),
  );
  const [[, held]] = directory.entries() as [[string, ReturnType<typeof entry>]];
  expect(new TextDecoder().decode(held.info)).toBe(held.reach);
  expect(directory.reachNow(held.reach, 1)).toBeDefined();
  expect(
    directory.reachNow(held.reach === "MNPQ2345" ? "RSTV2345" : "MNPQ2345", 1),
  ).toBeUndefined();
});

test("a directory that is full answers BUSY, and keeps the listings it has", async () => {
  const w = await world();
  const directory = new MemoryDiscoveryDirectory({ maxEntries: 1 });
  const f = await discoveryFixture(cleanup, { directory });
  const a = await f.node(w.remote, w.nodeCredentials, w.network);
  const b = await f.node(w.second, w.secondCredentials, w.network);
  expect(await list(a, { nearby: true })).toBe(DiscoveryStatus.OK);
  expect(await list(b, { nearby: true })).toBe(DiscoveryStatus.BUSY);
  expect(await list(a, { nearby: true, info: Uint8Array.of(1) })).toBe(DiscoveryStatus.OK);
  expect(await f.nearby()).toHaveLength(1);
  expect(() => new MemoryDiscoveryDirectory({ maxEntries: (1 << 20) + 1 })).toThrow();
  expect(() => new MemoryDiscoveryDirectory({ maxEntries: -1 })).toThrow();
});

test("a listing with every field at its bound, four name records of the largest envelope, fits the frame bound", () => {
  expect(MAX_LISTING).toBe(6284);
  const b = encodeListing({
    nearby: true,
    reach: "ZZZZZZZZ",
    reachTtlMs: MAX_REACH_TTL_MS,
    info: filled(MAX_INFO, 0xff),
    nameRecords: Array.from({ length: MAX_NAME_RECORDS }, () => filled(maxEnvelopeSize)),
  });
  expect(b.length).toBeLessThanOrEqual(MAX_LISTING);
  const got = decodeListing(b);
  expect(got?.nameRecords).toHaveLength(MAX_NAME_RECORDS);
  expect(got?.reachTtlMs).toBe(MAX_REACH_TTL_MS);
});

test("each listing field is checked at and past its bound, and decoded strictly", () => {
  const accepted = {
    empty: encodeListing({}),
    nearby: encodeListing({ nearby: true }),
    "reach 1 ms": encodeListing({ reach: "23456789", reachTtlMs: 1 }),
    "reach 10 min": encodeListing({ reach: "23456789", reachTtlMs: MAX_REACH_TTL_MS }),
    "info 64": encodeListing({ info: filled(MAX_INFO) }),
    "4 records": encodeListing({
      nameRecords: [filled(98), filled(98), filled(98), filled(maxEnvelopeSize)],
    }),
    "smallest record": encodeListing({ nameRecords: [filled(minEnvelopeSize)] }),
  };
  for (const [why, b] of Object.entries(accepted)) expect(decodeListing(b), why).toBeDefined();
  const good = encodeListing({ nearby: true });
  const refused = {
    "reach without ttl": encodeListing({ reach: "23456789" }),
    "ttl without reach": encodeListing({ reachTtlMs: 1000 }),
    "ttl past 10 min": encodeListing({ reach: "23456789", reachTtlMs: MAX_REACH_TTL_MS + 1 }),
    "lowercase reach": encodeListing({ reach: "abcdefgh", reachTtlMs: 1000 }),
    "short reach": encodeListing({ reach: "2345678", reachTtlMs: 1000 }),
    "reach off alphabet": encodeListing({ reach: "23456780", reachTtlMs: 1000 }),
    "info 65": encodeListing({ info: filled(MAX_INFO + 1) }),
    "5 records": encodeListing({ nameRecords: Array.from({ length: 5 }, () => filled(98)) }),
    "record too small": encodeListing({ nameRecords: [filled(minEnvelopeSize - 1)] }),
    "record too large": encodeListing({ nameRecords: [filled(maxEnvelopeSize + 1)] }),
    "empty record": encodeListing({ nameRecords: [new Uint8Array(0)] }),
    "unknown field": Uint8Array.of(0x4a, 1, 1),
    "nearby twice": Uint8Array.of(...good, ...good),
    "nearby false": Uint8Array.of(0x08, 0x00),
    "out of order": Uint8Array.of(...encodeListing({ info: Uint8Array.of(1) }), ...good),
    "wrong wire type": Uint8Array.of(0x20, 1),
    truncated: encodeListing({ info: filled(10) }).subarray(0, 5),
  };
  for (const [why, b] of Object.entries(refused)) expect(decodeListing(b), why).toBeUndefined();
});

// chunks reads parts one after another, then the end of the stream.
function chunks(...parts: Uint8Array[]) {
  let i = 0;
  return async () => (i < parts.length ? parts[i++]! : null);
}

test("a length past the bound is refused before the message is read, and the message must end the stream", async () => {
  const head = new Uint8Array(4);
  new DataView(head.buffer).setUint32(0, MAX_LISTING + 1);
  let reads = 0;
  const counted = async () => {
    reads++;
    return reads === 1 ? head : filled(MAX_LISTING + 1);
  };
  await expect(readFrame(counted, MAX_LISTING)).rejects.toBeInstanceOf(FrameInvalid);
  expect(reads).toBe(1);
  await expect(
    readFrame(chunks(Uint8Array.of(...frame(Uint8Array.of(1, 2)), 0)), MAX_LISTING),
  ).rejects.toBeInstanceOf(FrameInvalid);
  await expect(
    readFrame(chunks(frame(Uint8Array.of(1, 2)), Uint8Array.of(0)), MAX_LISTING),
  ).rejects.toBeInstanceOf(FrameInvalid);
  expect(await readFrame(chunks(frame(Uint8Array.of(1, 2))), MAX_LISTING)).toEqual(
    Uint8Array.of(1, 2),
  );
  // Split at every byte.
  expect(
    await readFrame(
      chunks(...[...frame(Uint8Array.of(1, 2))].map((b) => Uint8Array.of(b))),
      MAX_LISTING,
    ),
  ).toEqual(Uint8Array.of(1, 2));
  await expect(
    readFrame(chunks(frame(Uint8Array.of(1, 2)).subarray(0, 5)), MAX_LISTING),
  ).rejects.toBeInstanceOf(FrameInvalid);
});

test("results are framed as Go reads them, within their bound", () => {
  expect(encodeResult(DiscoveryStatus.OK)).toEqual(Uint8Array.of(0, 0, 0, 2, 0x08, 1));
  expect(encodeResult(DiscoveryStatus.COLLISION)).toEqual(Uint8Array.of(0, 0, 0, 2, 0x08, 2));
  expect(encodeResult(DiscoveryStatus.BUSY)).toEqual(Uint8Array.of(0, 0, 0, 2, 0x08, 3));
  expect(encodeResult(DiscoveryStatus.INVALID)).toEqual(Uint8Array.of(0, 0, 0, 2, 0x08, 4));
});

test("member sessions are refused service 6 at a relay with discovery", async () => {
  const w = await world();
  const f = await discoveryFixture(cleanup);
  const { session } = await import("../test-relay.ts");
  const { helloOf } = await import("../test-relay.ts");
  const member = await session(
    f.relay,
    w.network,
    () => helloOf(w.memberCredentials),
    cleanup,
    w.client,
  );
  expect(member.admitted).toBe(true);
  expect(await list(member.conn, { nearby: true })).toBe(1);
  expect(f.d.sessions()).toEqual([]);
});

test("the listing result carries the optional pairing page and allows its origin", async () => {
  const w = await world();
  for (const page of ["https://pair.example:443/join", ""]) {
    const f = await discoveryFixture(cleanup, { page });
    const a = await f.node(w.remote, w.nodeCredentials, w.network);
    const st = openServiceStream(a, DISCOVERY_SERVICE);
    await st.write(frame(encodeListing({})));
    await st.closeWrite();
    const answer = decodeClosed(
      DiscoveryResultSchema,
      await readFrame(() => st.read(), MAX_RESULT),
      { most: () => 0 },
    );
    expect(answer.status).toBe(DiscoveryStatus.OK);
    expect(answer.page).toBe(page);
    if (page) {
      const res = await f.ask("GET", "/nearby", {
        headers: { Origin: "https://pair.example:443" },
      });
      expect(res.headers.get("Access-Control-Allow-Origin")).toBe("https://pair.example:443");
    }
  }
  for (const page of [
    "ws://pair.example/",
    "https://pair.example/?query",
    "https://pair.example/#fragment",
    `https://pair.example/${"a".repeat(128)}`,
  ]) {
    expect(() => new DiscoveryService({ page })).toThrow(/page/);
  }
});
