import { afterEach, expect, test } from "vitest";
import type { ExtensionLink } from "../extension.ts";
import type { Stream } from "../mux/stream.ts";
import { type Device, device, fromText } from "./test-links.ts";
import { TestNode } from "./test-node.ts";

const devices: Device[] = [];
const nodes: TestNode[] = [];
afterEach(async () => {
  for (const d of devices.splice(0)) await d.state.close();
  for (const n of nodes.splice(0)) n.drop();
});

async function setup() {
  const d = await device({ collections: [] }, "member");
  const node = new TestNode();
  devices.push(d);
  nodes.push(node);
  return { d, node, r: d.state.node(node.key) };
}

const value = (data: Uint8Array | undefined) => data && fromText.decode(data);

test("mirrors and logs move to a replacement before the old link ends", async () => {
  const { d, node, r } = await setup();
  const old = node.link(d.ext);
  node.put("items", "a", "before");
  node.append("events", "before");
  const m = r.mirror("items");
  const entries: string[] = [];
  const log = r.log("events", {
    entries: (_at, batch) => entries.push(...batch.map((b) => fromText.decode(b))),
  });
  await expect.poll(() => m.synced && log.offset === 1n).toBe(true);
  node.link(d.ext);
  await expect.poll(() => node.served.filter((s) => s.request === "subscribe").length).toBe(2);
  await expect.poll(() => node.served.filter((s) => s.request === "subscribeLog").length).toBe(2);
  old();
  node.put("items", "a", "after");
  node.append("events", "after");
  await expect.poll(() => value(m.get("a")?.data)).toBe("after");
  await expect.poll(() => entries).toEqual(["before", "after"]);
});

// Delay delivery after a read completed, so a reset cannot retract it.
function delayed(link: ExtensionLink) {
  const open = link.openStream;
  const gate = Promise.withResolvers<void>();
  let holding = false;
  let held = 0;
  link.openStream = (opts) => {
    const st = open(opts);
    return new Proxy(st, {
      get(target, key) {
        if (key === "read")
          return async () => {
            const result = await target.read();
            if (holding) {
              held++;
              await gate.promise;
            }
            return result;
          };
        const member = Reflect.get(target, key, target);
        return typeof member === "function" ? member.bind(target) : member;
      },
    }) as Stream;
  };
  return {
    hold: () => (holding = true),
    pass: () => (holding = false),
    release: () => gate.resolve(),
    held: () => held,
  };
}

test("late old batches cannot overwrite a replacement or duplicate log entries", async () => {
  const { d, node, r } = await setup();
  let reads!: ReturnType<typeof delayed>;
  node.link({
    connected: (link) => {
      reads = delayed(link);
      d.ext.connected?.(link);
    },
    ended: (link) => d.ext.ended?.(link),
  });
  node.put("items", "a", "before");
  node.append("events", "before");
  const m = r.mirror("items");
  const entries: string[] = [];
  const log = r.log("events", {
    entries: (_at, batch) => entries.push(...batch.map((b) => fromText.decode(b))),
  });
  await expect.poll(() => m.synced && log.offset === 1n).toBe(true);
  reads.hold();
  node.put("items", "a", "obsolete");
  node.append("events", "next");
  await expect.poll(reads.held).toBe(2);
  node.put("items", "a", "current");
  node.link(d.ext);
  await expect.poll(() => value(m.get("a")?.data)).toBe("current");
  await expect.poll(() => log.offset).toBe(2n);
  reads.release();
  await new Promise((resolve) => setTimeout(resolve, 1100));
  expect(value(m.get("a")?.data)).toBe("current");
  expect(entries).toEqual(["before", "next"]);
  expect(m.error).toBeUndefined();
  expect(log.error).toBeUndefined();
  expect(node.served.filter((s) => s.request === "subscribe")).toHaveLength(2);
  expect(node.served.filter((s) => s.request === "subscribeLog")).toHaveLength(2);
});

test("a closed remote never restarts subscriptions on another link", async () => {
  const { d, node, r } = await setup();
  node.link(d.ext);
  const m = r.mirror("items");
  const log = r.log("events", { entries: () => {} });
  await expect.poll(() => m.synced).toBe(true);
  await expect.poll(() => node.served.some((s) => s.request === "subscribeLog")).toBe(true);
  r.close();
  const before = node.served.length;
  node.link(d.ext);
  node.put("items", "a", "after");
  node.append("events", "after");
  await new Promise((resolve) => setTimeout(resolve, 1100));
  expect(node.served).toHaveLength(before);
  expect(r.state).toBe("closed");
  expect(m.size).toBe(0);
  expect(log.offset).toBe(0n);
});

test("pending commands replay on the replacement and release their obsolete streams", async () => {
  const { d, node, r } = await setup();
  const old = node.link(d.ext);
  await expect.poll(() => r.state).toBe("connected");
  node.answer = false;
  const command = r.command("put", new TextEncoder().encode("items\0a\0once"));
  await expect.poll(() => node.unanswered).toBe(1);
  node.answer = true;
  node.link(d.ext);
  expect(await command).toEqual({ accepted: true, result: new Uint8Array() });
  await expect.poll(() => node.unanswered).toBe(0);
  expect(node.ran).toBe(1);
  old();
  expect(await r.command("put", new TextEncoder().encode("items\0b\0new"))).toEqual({
    accepted: true,
    result: new Uint8Array(),
  });
  expect(node.ran).toBe(2);
});

test("a command held for persistence takes the replacement link when released", async () => {
  const { d, node, r } = await setup();
  let opened = 0;
  node.link({
    connected: (link) => {
      const open = link.openStream;
      link.openStream = (o) => {
        opened++;
        return open(o);
      };
      d.ext.connected?.(link);
    },
    ended: (link) => d.ext.ended?.(link),
  });
  await expect.poll(() => r.state).toBe("connected");
  const saved = Promise.withResolvers<void>();
  r.watchPending(async (pending) => {
    if (pending.some((p) => p.epoch)) await saved.promise;
  });
  const command = r.command("put", new TextEncoder().encode("items\0a\0kept"));
  node.link(d.ext);
  await expect.poll(() => node.served.filter((s) => s.request === "info").length).toBe(2);
  saved.resolve();
  expect(await command).toEqual({ accepted: true, result: new Uint8Array() });
  expect(opened).toBe(1);
  expect(node.ran).toBe(1);
});

test("an obsolete command failure cannot settle the replacement attempt", async () => {
  const { d, node, r } = await setup();
  let reads!: ReturnType<typeof delayed>;
  node.link({
    connected: (link) => {
      reads = delayed(link);
      d.ext.connected?.(link);
    },
    ended: (link) => d.ext.ended?.(link),
  });
  await expect.poll(() => r.state).toBe("connected");
  reads.hold();
  node.commands.set("change", () => ({ failure: "internal" }));
  const command = r.command("change", new Uint8Array());
  // Record the rejection too, so a failure is observed without an unhandled promise.
  const result = command.catch((e: unknown) => e);
  await expect.poll(reads.held).toBe(1);
  reads.pass();
  const answer = Promise.withResolvers<void>();
  node.commands.set("change", async () => {
    await answer.promise;
    return { accepted: true };
  });
  const replacement = node.link(d.ext);
  await expect.poll(() => node.ran).toBe(2);
  replacement();
  await expect.poll(() => node.ran).toBe(3);
  reads.release();
  await new Promise((resolve) => setTimeout(resolve, 20));
  expect(r.pendingCommands()).toHaveLength(1);
  answer.resolve();
  expect(await result).toEqual({ accepted: true, result: new Uint8Array() });
});

test("late old cleanup cannot cancel a replacement subscription's retry", async () => {
  const { d, node, r } = await setup();
  let reads!: ReturnType<typeof delayed>;
  node.link({
    connected: (link) => {
      reads = delayed(link);
      d.ext.connected?.(link);
    },
    ended: (link) => d.ext.ended?.(link),
  });
  node.put("items", "a", "before");
  const m = r.mirror("items");
  await expect.poll(() => m.synced).toBe(true);
  reads.hold();
  node.put("items", "a", "held");
  await expect.poll(reads.held).toBe(1);
  let opened = 0;
  node.link({
    connected: (link) => {
      const open = link.openStream;
      link.openStream = (o) => {
        // Info succeeds; opening the first replacement subscription fails.
        if (++opened === 2) throw new Error("stream temporarily unavailable");
        return open(o);
      };
      d.ext.connected?.(link);
    },
    ended: (link) => d.ext.ended?.(link),
  });
  await expect.poll(() => opened).toBe(2);
  reads.release();
  node.put("items", "a", "current");
  await expect.poll(() => value(m.get("a")?.data), { timeout: 3000 }).toBe("current");
  expect(opened).toBe(3);
});
