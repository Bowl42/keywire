import { hexToBytes as h } from "@noble/hashes/utils.js";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import vectors from "../../../../testdata/vectors/roster/envelopes.json";
import { Client } from "./client.ts";
import { type Extension, MAX_ROLE_LISTENERS, type RoleFeed, RoleFeeds } from "./extension.ts";
import type { Stream } from "./mux/stream.ts";
import type { Keypair } from "./noise/crypto.ts";
import { Roster } from "./roster/state.ts";

const network = h(vectors.network_id);
const vector = (name: string) => h(vectors.cases.find((c) => c.name === name)!.envelope);
const noise = (name: string) => h(vectors.keys.find((k) => k.name === name)!.noise);
const phone = noise("phone-1");
const serve = (_: unknown, stream: Stream) => stream.reset(0);

beforeEach(() => {
  vi.useFakeTimers({
    toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval", "Date"],
  });
  vi.setSystemTime(vectors.now);
});
afterEach(() => {
  vi.useRealTimers();
});

const client = (roster: Roster, extensions: Extension[], more: object = {}) =>
  new Client({
    app: "test",
    network,
    keypair: { publicKey: phone } as unknown as Keypair,
    roster,
    events: null,
    passive: true,
    extensions,
    ...more,
  });

const feedOf = (service: number, got: { feed?: RoleFeed }): Extension => ({
  service,
  serve,
  attach: (a) => {
    got.feed = a.role;
  },
});

const microtasks = () => new Promise<void>((r) => queueMicrotask(r));

test("attach gets the Client's key and a feed of its role", () => {
  for (const [records, want] of [
    [
      [vector("valid-owner_add")],
      { role: "none", generation: 1, ownerSince: 0, admittedSince: 0, roster: 1 },
    ],
    [
      [vector("valid-owner_add"), vector("valid-member")],
      { role: "member", generation: 1, ownerSince: 0, admittedSince: 1, roster: 1 },
    ],
  ] as const) {
    let self: Uint8Array | undefined;
    const got: { feed?: RoleFeed } = {};
    const c = client(Roster.open(network, [...records], vectors.now), [
      {
        ...feedOf(16, got),
        attach: (a) => {
          self = a.self;
          got.feed = a.role;
        },
      },
    ]);
    expect(self).toEqual(phone);
    expect(got.feed!.state()).toEqual({ ...want, closed: false });
    c.close();
  }
});

test("each extension's feed follows the role the roster gives", async () => {
  const roster = Roster.open(network, [vector("valid-owner_add")], vectors.now);
  const a: { feed?: RoleFeed } = {};
  const b: { feed?: RoleFeed } = {};
  const c = client(roster, [feedOf(16, a), feedOf(17, b)]);
  expect(a.feed).not.toBe(b.feed);
  const calls = { a: 0, b: 0 };
  a.feed!.onChange(() => calls.a++);
  b.feed!.onChange(() => calls.b++);
  roster.apply([vector("valid-member")], vectors.now);
  await vi.advanceTimersByTimeAsync(60_000);
  await microtasks();
  expect(calls).toEqual({ a: 1, b: 1 });
  expect(a.feed!.state()).toEqual({
    role: "member",
    generation: 2,
    ownerSince: 0,
    admittedSince: 2,
    roster: 2,
    closed: false,
  });
  roster.apply([vector("valid-revoke")], vectors.now);
  await vi.advanceTimersByTimeAsync(60_000);
  await microtasks();
  expect(b.feed!.state().role).toBe("none");
  expect(b.feed!.state().generation).toBe(3);
  expect(b.feed!.state().roster).toBe(3);
  c.close();
  expect(vi.getTimerCount()).toBe(0);
});

test("a feed coalesces, and owner, member, owner leaves ownerSince past it", async () => {
  const feeds = new RoleFeeds(() => {});
  const f = feeds.make("owner", "");
  let calls = 0;
  f.onChange(() => calls++);
  feeds.set("member", "");
  feeds.set("owner", "");
  await microtasks();
  expect(calls).toBe(1);
  expect(f.state()).toEqual({
    role: "owner",
    generation: 3,
    ownerSince: 3,
    admittedSince: 1,
    roster: 1,
    closed: false,
  });
});

test("TSListenersBounded: a feed holds at most MAX_ROLE_LISTENERS listeners", () => {
  const f = new RoleFeeds(() => {}).make(undefined, "");
  const off = Array.from({ length: MAX_ROLE_LISTENERS }, () => f.onChange(() => {}));
  expect(() => f.onChange(() => {})).toThrow(RangeError);
  off[0]!();
  f.onChange(() => {});
});

test("a feed ends with the Client: a last call, closed, then no listeners", async () => {
  const got: { feed?: RoleFeed } = {};
  const c = client(Roster.open(network, [vector("valid-owner_add")], vectors.now), [
    feedOf(16, got),
  ]);
  const seen: boolean[] = [];
  got.feed!.onChange(() => seen.push(got.feed!.state().closed));
  c.close();
  expect(seen).toEqual([true]);
  expect(() => got.feed!.onChange(() => {})).toThrow(/closed/);
  await microtasks();
  expect(seen).toEqual([true]);
});

test("an invalid option attaches nothing", () => {
  let attached = 0;
  const ext: Extension = { service: 16, serve, attach: () => void attached++ };
  const roster = Roster.open(network, [vector("valid-owner_add")], vectors.now);
  for (const more of [
    { retryMinMs: -1 },
    { retryMinMs: 10, retryMaxMs: 5 },
    { acceptQueue: 0 },
    { pendingHandshakes: 1.5 },
    { extensions: [ext, { service: 16, serve }] },
    { extensions: [ext, { service: 3, serve }] },
  ])
    expect(() => client(roster, [ext], more), JSON.stringify(more)).toThrow();
  expect(attached).toBe(0);
  expect(vi.getTimerCount()).toBe(0);
});

test("a failing attach ends the feeds made before it, and leaves nothing", () => {
  const first: { feed?: RoleFeed } = {};
  let ended = false;
  expect(() =>
    client(Roster.open(network, [vector("valid-owner_add")], vectors.now), [
      {
        service: 16,
        serve,
        attach: (a) => {
          first.feed = a.role;
          a.role.onChange(() => (ended = a.role.state().closed));
        },
      },
      {
        service: 17,
        serve,
        attach: () => {
          throw new Error("not mine");
        },
      },
    ]),
  ).toThrow(/not mine/);
  expect(first.feed!.state().closed).toBe(true);
  expect(ended).toBe(true);
  expect(vi.getTimerCount()).toBe(0);
});

test("RosterCountRisesOnEveryChange: the roster count rises with admissions, alone or with the role", async () => {
  const feeds = new RoleFeeds(() => {});
  const f = feeds.make("member", "a");
  let calls = 0;
  f.onChange(() => calls++);
  feeds.set("member", "b");
  await microtasks();
  expect(calls).toBe(1);
  expect(f.state()).toMatchObject({ role: "member", generation: 1, roster: 2 });
  feeds.set("owner", "c");
  expect(f.state()).toMatchObject({ role: "owner", generation: 2, ownerSince: 2, roster: 3 });
  feeds.set("owner", "c");
  await microtasks();
  expect(calls).toBe(2);
  expect(f.state().roster).toBe(3);
});

test("RosterCountUnchangedWithoutAdmissionChange: a node record admits no one anew", async () => {
  const roster = Roster.open(
    network,
    [vector("valid-owner_add"), vector("valid-member")],
    vectors.now,
  );
  const got: { feed?: RoleFeed } = {};
  const c = client(roster, [feedOf(16, got)]);
  let calls = 0;
  got.feed!.onChange(() => calls++);
  roster.apply([vector("valid-network")], vectors.now);
  await vi.advanceTimersByTimeAsync(60_000);
  await microtasks();
  expect(calls).toBe(0);
  expect(got.feed!.state().roster).toBe(1);
  c.close();
});

test("RosterCountRisesOnPeerExpiry: the periodic check finds an admission expired, here its own", async () => {
  const roster = Roster.open(
    network,
    [vector("valid-owner_add"), vector("valid-member")],
    vectors.now,
  );
  const got: { feed?: RoleFeed } = {};
  const c = client(roster, [feedOf(16, got)]);
  const expires = roster.members(vectors.now)[0]!.expiresMs;
  vi.setSystemTime(expires + 3_600_000);
  await vi.advanceTimersByTimeAsync(60_000);
  await microtasks();
  expect(got.feed!.state()).toMatchObject({ role: "none", roster: 2 });
  c.close();
});
