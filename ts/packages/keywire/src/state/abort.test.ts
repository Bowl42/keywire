// How a Remote's query and channel open give up on an abort signal: at
// once, with the copy of the caller's bytes zeroed and dropped, no stream
// left open and no answer delivered after; and how an aborted command
// never sent leaves no copy behind.
import { afterEach, expect, test } from "vitest";
import { testHooks } from "./remote.ts";
import type { StateOptions } from "./state.ts";
import { type Device, device, text } from "./test-links.ts";
import { TestNode } from "./test-node.ts";

const open: Device[] = [];
let copies: Uint8Array[] = [];
afterEach(async () => {
  testHooks.copied = undefined;
  for (const d of open.splice(0)) await d.state.close();
});

async function setup(linked: boolean, opts: Partial<StateOptions> = {}) {
  const node = new TestNode();
  const d = await device({ collections: [], ...opts }, "member");
  open.push(d);
  await d.state.ready();
  const r = d.state.node(node.key);
  if (linked) {
    node.link(d.ext);
    await expect.poll(() => r.state).toBe("connected");
  }
  copies = [];
  testHooks.copied = (b) => copies.push(b);
  return { node, d, r };
}

const secret = () => text.encode("a secret payload");
const zeroed = (b: Uint8Array | undefined) => b?.every((x) => x === 0) === true;
const served = (node: TestNode, request: string) =>
  node.served.filter((s) => s.request === request).length;
const settle = () => new Promise((r) => setTimeout(r, 50));

test("a query aborted while it waits for a link rejects with the reason, its copy zeroed", async () => {
  const { node, d, r } = await setup(false);
  const ac = new AbortController();
  const asked = r.query("q", secret(), { signal: ac.signal });
  await settle();
  const why = new Error("given up");
  ac.abort(why);
  await expect(asked).rejects.toBe(why);
  expect(copies).toHaveLength(1);
  expect(zeroed(copies[0])).toBe(true);
  // A link that comes after carries nothing of it.
  node.link(d.ext);
  await expect.poll(() => r.state).toBe("connected");
  await settle();
  expect(served(node, "query")).toBe(0);
});

test("a query aborted before its first frame sends nothing", async () => {
  const { node, r } = await setup(true);
  const ac = new AbortController();
  const asked = r.query("q", secret(), { signal: ac.signal });
  ac.abort();
  await expect(asked).rejects.toMatchObject({ name: "AbortError" });
  expect(zeroed(copies[0])).toBe(true);
  await settle();
  expect(served(node, "query")).toBe(0);
});

test("a query aborted while it waits for its turn leaves the queue at once", async () => {
  const { node, r } = await setup(true, { maxQuerying: 1, maxWaitingQueries: 1 });
  let release!: () => void;
  node.queries.set("q", () => new Promise((res) => (release = () => res(Uint8Array.of(1)))));
  const first = r.query("q", Uint8Array.of(1));
  await expect.poll(() => served(node, "query")).toBe(1);
  const ac = new AbortController();
  const waiting = r.query("q", secret(), { signal: ac.signal });
  ac.abort();
  await expect(waiting).rejects.toMatchObject({ name: "AbortError" });
  expect(zeroed(copies[1])).toBe(true);
  // Its place in the queue is free: another may wait.
  const next = r.query("q", Uint8Array.of(2));
  release();
  await first;
  await expect.poll(() => served(node, "query")).toBe(2);
  release();
  await next;
  expect(served(node, "query")).toBe(2);
});

test("a query aborted after it was written delivers no answer that comes later", async () => {
  const { node, r } = await setup(true);
  let answer!: () => void;
  node.queries.set("q", () => new Promise((res) => (answer = () => res(Uint8Array.of(9)))));
  const ac = new AbortController();
  let delivered = false;
  const asked = r.query("q", secret(), { signal: ac.signal }).then((v) => {
    delivered = true;
    return v;
  });
  await expect.poll(() => served(node, "query")).toBe(1);
  const why = new Error("given up");
  ac.abort(why);
  await expect(asked).rejects.toBe(why);
  expect(zeroed(copies[0])).toBe(true);
  answer();
  await settle();
  expect(delivered).toBe(false);
});

test("a channel open aborted while it waits for a link rejects with the reason, its copy zeroed", async () => {
  const { node, d, r } = await setup(false);
  const ac = new AbortController();
  const opening = r.openChannel("echo", secret(), { signal: ac.signal });
  await settle();
  const why = new Error("given up");
  ac.abort(why);
  await expect(opening).rejects.toBe(why);
  expect(copies).toHaveLength(1);
  expect(zeroed(copies[0])).toBe(true);
  node.link(d.ext);
  await expect.poll(() => r.state).toBe("connected");
  await settle();
  expect(served(node, "openChannel")).toBe(0);
});

test("a channel open aborted before its first frame sends nothing", async () => {
  const { node, r } = await setup(true);
  const ac = new AbortController();
  const opening = r.openChannel("echo", secret(), { signal: ac.signal });
  ac.abort();
  await expect(opening).rejects.toMatchObject({ name: "AbortError" });
  expect(zeroed(copies[0])).toBe(true);
  await settle();
  expect(served(node, "openChannel")).toBe(0);
});

test("a channel open aborted after it was written hands out no channel, opened or not", async () => {
  const { node, r } = await setup(true);
  let let_ = (): void => {};
  node.channelGate = new Promise<void>((res) => (let_ = res));
  const ac = new AbortController();
  let handed = false;
  const opening = r.openChannel("echo", secret(), { signal: ac.signal }).then((ch) => {
    handed = true;
    return ch;
  });
  await expect.poll(() => served(node, "openChannel")).toBe(1);
  const why = new Error("given up");
  ac.abort(why);
  await expect(opening).rejects.toBe(why);
  expect(zeroed(copies[0])).toBe(true);
  // The Node opens it now: the stream is gone, and nothing reaches the
  // caller.
  let_();
  await expect.poll(() => node.channelsReset).toBe(1);
  expect(handed).toBe(false);
});

test("an already aborted signal copies nothing and opens nothing", async () => {
  const { node, r } = await setup(true);
  const ac = new AbortController();
  const why = new Error("before");
  ac.abort(why);
  await expect(r.query("q", secret(), { signal: ac.signal })).rejects.toBe(why);
  await expect(r.openChannel("echo", secret(), { signal: ac.signal })).rejects.toBe(why);
  expect(copies).toHaveLength(0);
  await settle();
  expect(served(node, "query") + served(node, "openChannel")).toBe(0);
});

test("without a signal, queries and channels behave as they did", async () => {
  const { r } = await setup(true);
  expect(new TextDecoder().decode(await r.query("upper", text.encode("ab")))).toBe("AB");
  const ch = await r.openChannel("echo", text.encode("hi"));
  expect(new TextDecoder().decode((await ch.recv())!)).toBe("hi");
  await ch.close();
  // Nothing zeroed: the copies were taken and used as before.
  expect(copies.every((c) => !zeroed(c))).toBe(true);
});

test("a command aborted before it was sent leaves its copy zeroed", async () => {
  const { r } = await setup(false);
  const ac = new AbortController();
  const why = new Error("withdrawn");
  const done = r.command("put", secret(), { signal: ac.signal });
  await settle();
  ac.abort(why);
  await expect(done).rejects.toBe(why);
  expect(copies).toHaveLength(1);
  expect(zeroed(copies[0])).toBe(true);
  expect(r.pendingCommands()).toHaveLength(0);
});

// A Node Buffer's slice is a view of its memory: the copies taken must be
// copies of a Buffer too, so an abort never touches the caller's bytes.
const NodeBuffer = (globalThis as { Buffer?: { from(b: ArrayLike<number>): Uint8Array } }).Buffer;
const bufferView = () => {
  const whole = NodeBuffer!.from(Array.from({ length: 64 }, (_, i) => i + 1));
  return { view: whole.subarray(8, 40), want: Array.from({ length: 32 }, (_, i) => i + 9) };
};

test.skipIf(!NodeBuffer)("an abort leaves a caller's Buffer as it was", async () => {
  const { r } = await setup(false);
  const q = bufferView();
  const ch = bufferView();
  const cmd = bufferView();
  const ac = new AbortController();
  const asked = r.query("q", q.view, { signal: ac.signal });
  const opening = r.openChannel("echo", ch.view, { signal: ac.signal });
  const done = r.command("put", cmd.view, { signal: ac.signal });
  await settle();
  ac.abort();
  await expect(asked).rejects.toMatchObject({ name: "AbortError" });
  await expect(opening).rejects.toMatchObject({ name: "AbortError" });
  await expect(done).rejects.toMatchObject({ name: "AbortError" });
  expect(copies.length).toBe(3);
  expect(copies.every(zeroed)).toBe(true);
  expect([...q.view]).toEqual(q.want);
  expect([...ch.view]).toEqual(ch.want);
  expect([...cmd.view]).toEqual(cmd.want);
});

test.skipIf(!NodeBuffer)(
  "a pending command saved before an abort resumes with its bytes",
  async () => {
    const { node, d, r } = await setup(false);
    const got: Uint8Array[] = [];
    node.commands.set("keep", (p) => {
      got.push(new Uint8Array(p));
      return { accepted: true };
    });
    const b = bufferView();
    const ac = new AbortController();
    const done = r.command("keep", b.view, { signal: ac.signal });
    const saved = r.pendingCommands()[0]!;
    ac.abort();
    await expect(done).rejects.toMatchObject({ name: "AbortError" });
    expect([...saved.payload]).toEqual(b.want);
    node.link(d.ext);
    await expect.poll(() => r.state).toBe("connected");
    expect(await r.resume(saved)).toEqual({ accepted: true });
    expect(got.map((p) => [...p])).toEqual([b.want]);
  },
);

// counted is a signal whose abort listeners are counted as they are added
// and removed.
function counted(): { signal: AbortSignal; listeners: () => number } {
  const { signal } = new AbortController();
  const held = new Set<unknown>();
  const add = signal.addEventListener.bind(signal);
  const remove = signal.removeEventListener.bind(signal);
  signal.addEventListener = ((type: string, l: EventListenerOrEventListenerObject, o?: unknown) => {
    if (type === "abort") held.add(l);
    add(type, l, o as AddEventListenerOptions);
  }) as typeof signal.addEventListener;
  signal.removeEventListener = ((
    type: string,
    l: EventListenerOrEventListenerObject,
    o?: unknown,
  ) => {
    if (type === "abort") held.delete(l);
    remove(type, l, o as EventListenerOptions);
  }) as typeof signal.removeEventListener;
  return { signal, listeners: () => held.size };
}

test("a call holds one listener on its signal while it waits, and none once settled", async () => {
  const { node, d, r } = await setup(false, { maxQuerying: 1, maxWaitingQueries: 4 });
  // Waiting for a link.
  const q = counted();
  const c = counted();
  const asked = r.query("upper", text.encode("ab"), { signal: q.signal });
  const opening = r.openChannel("echo", text.encode("hi"), { signal: c.signal });
  await settle();
  expect(q.listeners()).toBe(1);
  expect(c.listeners()).toBe(1);
  node.link(d.ext);
  expect(new TextDecoder().decode(await asked)).toBe("AB");
  const ch = await opening;
  await ch.close();
  expect(q.listeners()).toBe(0);
  expect(c.listeners()).toBe(0);
  // Waiting for its turn.
  let release!: () => void;
  node.queries.set("q", () => new Promise((res) => (release = () => res(Uint8Array.of(1)))));
  const first = r.query("q", Uint8Array.of(1));
  await expect.poll(() => served(node, "query")).toBe(2);
  const w = counted();
  const waiting = r.query("q", Uint8Array.of(2), { signal: w.signal });
  await settle();
  expect(w.listeners()).toBe(1);
  release();
  await first;
  await expect.poll(() => served(node, "query")).toBe(3);
  release();
  await waiting;
  expect(w.listeners()).toBe(0);
});
