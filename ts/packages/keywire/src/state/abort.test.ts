// How a Remote's query and channel open give up on an abort signal: at
// once, with the copy of the caller's bytes zeroed and dropped, no stream
// left open and no answer delivered after; how an aborted command never
// sent leaves no copy behind; and how every call drops its copy once it
// settled, however, signal or not.
import { afterEach, expect, test } from "vitest";
import { Uncertain } from "./errors.ts";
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
  // The copies were taken and used as before, and dropped once settled.
  expect(copies).toHaveLength(2);
  expect(copies.every(zeroed)).toBe(true);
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
    expect(await r.resume(saved)).toEqual({ accepted: true, result: new Uint8Array() });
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

// payloadOf is a caller's bytes: a view of a larger Node Buffer where
// there is one, so a copy that shared them would show, else plain bytes.
const payloadOf = () => {
  if (NodeBuffer) return bufferView();
  const want = Array.from({ length: 32 }, (_, i) => i + 9);
  return { view: Uint8Array.from(want), want };
};

// same answers a query with its args.
const same = async (args: Uint8Array) => new Uint8Array(args);

for (const withSignal of [true, false]) {
  const opts = () => (withSignal ? { signal: new AbortController().signal } : {});
  const how = withSignal ? "with a signal" : "without a signal";

  test(`a query answered drops its copy, ${how}, the caller's bytes untouched`, async () => {
    const { node, r } = await setup(true);
    node.queries.set("same", same);
    const b = payloadOf();
    expect([...(await r.query("same", b.view, opts()))]).toEqual(b.want);
    expect(copies).toHaveLength(1);
    expect(zeroed(copies[0])).toBe(true);
    expect([...b.view]).toEqual(b.want);
  });

  test(`a channel opened drops its copy before it is handed out, ${how}`, async () => {
    const { r } = await setup(true);
    const b = payloadOf();
    let atHand: boolean | undefined;
    const ch = await r.openChannel("echo", b.view, opts()).then((c) => {
      atHand = zeroed(copies[0]);
      return c;
    });
    expect(atHand).toBe(true);
    expect(copies).toHaveLength(1);
    // The Node got the payload all the same.
    expect([...(await ch.recv())!]).toEqual(b.want);
    await ch.close();
    expect([...b.view]).toEqual(b.want);
  });

  test(`a channel open refused drops its copy, ${how}`, async () => {
    const { r } = await setup(true);
    const b = payloadOf();
    await expect(r.openChannel("none", b.view, opts())).rejects.toMatchObject({
      code: "not_found",
    });
    expect(copies).toHaveLength(1);
    expect(zeroed(copies[0])).toBe(true);
    expect([...b.view]).toEqual(b.want);
  });
}

test("a query asked again keeps its copy until it is answered", async () => {
  const { node, r } = await setup(true);
  let asked = 0;
  const whole: boolean[] = [];
  node.queries.set("q", async (args) => {
    asked++;
    whole.push(!zeroed(copies[0]));
    return asked < 3 ? { failure: "busy" } : new Uint8Array(args);
  });
  const b = payloadOf();
  expect([...(await r.query("q", b.view))]).toEqual(b.want);
  expect(whole).toEqual([true, true, true]);
  expect(zeroed(copies[0])).toBe(true);
});

// pendingThenLinked submits command name with a caller's bytes on a
// Remote with no link, saves its PendingCommand, then links: the command
// settles as the Node has it.
async function pendingThenLinked(name: string) {
  const s = await setup(false);
  const got: number[][] = [];
  s.node.commands.set("keep", (p) => {
    got.push([...p]);
    return { accepted: true };
  });
  s.node.commands.set("deny", (p) => {
    got.push([...p]);
    return { accepted: false, code: "denied", message: "no" };
  });
  const b = payloadOf();
  const done = s.r.command(name, b.view);
  const saved = s.r.pendingCommands()[0]!;
  expect(zeroed(copies[0])).toBe(false);
  s.node.link(s.d.ext);
  return { ...s, b, done, saved, got };
}

test("an accepted command's outbox copy is zeroed; a PendingCommand saved before keeps its bytes", async () => {
  const { r, b, done, saved, got } = await pendingThenLinked("keep");
  expect(await done).toEqual({ accepted: true, result: new Uint8Array() });
  expect(copies).toHaveLength(1);
  expect(zeroed(copies[0])).toBe(true);
  expect([...saved.payload]).toEqual(b.want);
  expect([...b.view]).toEqual(b.want);
  // Resumed, it is the same command: answered from its outcome, the Node
  // having run it once, with its bytes.
  expect(await r.resume(saved)).toEqual({ accepted: true, result: new Uint8Array() });
  expect(got).toEqual([b.want]);
  expect(zeroed(copies[1])).toBe(true);
  expect([...saved.payload]).toEqual(b.want);
});

test("a rejected command's outbox copy is zeroed; a PendingCommand saved before keeps its bytes", async () => {
  const { r, b, done, saved, got } = await pendingThenLinked("deny");
  expect(await done).toEqual({ accepted: false, code: "denied", message: "no" });
  expect(zeroed(copies[0])).toBe(true);
  expect([...saved.payload]).toEqual(b.want);
  expect([...b.view]).toEqual(b.want);
  expect(await r.resume(saved)).toEqual({ accepted: false, code: "denied", message: "no" });
  expect(got).toEqual([b.want]);
});

test("an uncertain command's outbox copy is zeroed once settled; a PendingCommand saved before keeps its bytes", async () => {
  const { node, d, r } = await setup(true);
  const got: number[][] = [];
  node.commands.set("keep", (p) => {
    got.push([...p]);
    return { accepted: true };
  });
  node.answer = false;
  const b = payloadOf();
  const done = r.command("keep", b.view);
  await expect.poll(() => node.ran).toBe(1);
  const saved = r.pendingCommands()[0]!;
  // It may still be sent again: its copy whole.
  expect(zeroed(copies[0])).toBe(false);
  node.drop();
  node.outcomeEpoch = new Uint8Array(16).fill(3);
  node.answer = true;
  node.link(d.ext);
  await expect(done).rejects.toBeInstanceOf(Uncertain);
  expect(zeroed(copies[0])).toBe(true);
  expect([...saved.payload]).toEqual(b.want);
  expect([...b.view]).toEqual(b.want);
  // The application settles it from its own copy: submitted again under
  // its id, it goes with its bytes, and the Node, holding its outcome,
  // answers from it without running it again.
  await expect.poll(() => r.state).toBe("connected");
  const { epoch: _, ...unsent } = saved;
  expect(await r.resume(unsent)).toEqual({ accepted: true, result: new Uint8Array() });
  expect(got).toEqual([b.want]);
  expect(zeroed(copies[1])).toBe(true);
});
