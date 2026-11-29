// How a Remote asks queries: a few at once, a bounded number waiting, a
// busy Node asked again a few times, a lost link once or twice.
import { afterEach, expect, test } from "vitest";
import { Failure } from "./errors.ts";
import type { StateOptions } from "./state.ts";
import { type Device, device } from "./test-links.ts";
import { TestNode } from "./test-node.ts";

const open: Device[] = [];
afterEach(async () => {
  for (const d of open.splice(0)) await d.state.close();
});

const answer = Uint8Array.of(1);
const args = Uint8Array.of(0);

async function setup(opts: Partial<StateOptions> = {}, linked = true) {
  const node = new TestNode();
  const d = await device({ collections: [], ...opts }, "member");
  open.push(d);
  await d.state.ready();
  const r = d.state.node(node.key);
  if (linked) {
    node.link(d.ext);
    await expect.poll(() => r.state).toBe("connected");
  }
  return { node, d, r };
}

test("asks at most its limit at once and the rest as earlier ones are answered", async () => {
  const { node, r } = await setup({ maxQuerying: 2, maxWaitingQueries: 10 });
  const pending: (() => void)[] = [];
  let asking = 0;
  let most = 0;
  node.queries.set("q", async () => {
    most = Math.max(most, ++asking);
    await new Promise<void>((resolve) => pending.push(resolve));
    asking--;
    return answer;
  });
  const all = Promise.all(Array.from({ length: 5 }, () => r.query("q", args)));
  let answered = 0;
  while (answered < 5) {
    await expect.poll(() => pending.length).toBeGreaterThan(0);
    pending.shift()!();
    answered++;
  }
  expect(await all).toHaveLength(5);
  expect(most).toBe(2);
});

test("refuses a query once as many wait as it keeps", async () => {
  const { node, r } = await setup({ maxQuerying: 1, maxWaitingQueries: 1 });
  let asked = 0;
  node.queries.set("q", () => {
    asked++;
    return new Promise(() => {});
  });
  void r.query("q", args).catch(() => {});
  await expect.poll(() => asked).toBe(1);
  void r.query("q", args).catch(() => {});
  await expect(r.query("q", args)).rejects.toMatchObject({ code: "busy" });
});

test("asks a busy Node again a few times, then gives its answer up", async () => {
  const { node, r } = await setup();
  let asked = 0;
  node.queries.set("busy", async () => {
    asked++;
    return { failure: "busy" };
  });
  await expect(r.query("busy", args)).rejects.toMatchObject({ code: "busy" });
  // Once, then after each of the three waits.
  expect(asked).toBe(4);
  let calls = 0;
  node.queries.set("later", async () => (++calls === 1 ? { failure: "busy" } : answer));
  expect(await r.query("later", args)).toEqual(answer);
  expect(calls).toBe(2);
}, 10_000);

test("does not ask again a query the Node refused for another reason", async () => {
  const { node, r } = await setup();
  let asked = 0;
  node.queries.set("q", async () => {
    asked++;
    return { failure: "invalid" };
  });
  await expect(r.query("q", args)).rejects.toMatchObject({ code: "invalid" });
  expect(asked).toBe(1);
});

test("asks again on the next link a query whose link was lost, twice at most", async () => {
  const { node, d, r } = await setup();
  let asked = 0;
  node.queries.set("q", async () => {
    if (++asked === 1) {
      // The link is lost under the first asking; the next one answers.
      node.drop();
      setTimeout(() => node.link(d.ext), 10);
      return new Promise(() => {});
    }
    return answer;
  });
  expect(await r.query("q", args)).toEqual(answer);
  expect(asked).toBe(2);
  let lost = 0;
  node.queries.set("lossy", async () => {
    lost++;
    node.drop();
    setTimeout(() => node.link(d.ext), 10);
    return new Promise(() => {});
  });
  await expect(r.query("lossy", args)).rejects.toThrow();
  expect(lost).toBe(3);
}, 15_000);

test("waits for a link, and fails when none comes", async () => {
  // The wait must outlast the link's adoption, an exchange of its own, on
  // a runner however slow; the wait that ends is a second device's.
  const { node, d, r } = await setup({ connectWaitMs: 5_000 }, false);
  const early = r.query("upper", Uint8Array.of(0x61));
  setTimeout(() => node.link(d.ext), 50);
  expect(new TextDecoder().decode(await early)).toBe("A");
  const { d: short } = await setup({ connectWaitMs: 200 }, false);
  const nowhere = short.state.node(new Uint8Array(32).fill(9));
  const never = nowhere.query("upper", Uint8Array.of(0x61));
  await expect(never).rejects.toBeInstanceOf(Failure);
  await expect(never).rejects.toMatchObject({ code: "unreachable" });
});
