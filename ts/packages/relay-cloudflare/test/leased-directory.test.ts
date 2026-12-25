import {
  type DiscoveryEntry,
  MemoryDiscoveryDirectory,
} from "@openvandra/keywire/relay-server/discovery";
import { expect, test } from "vitest";
import { type Kept, LEASE_MS, LeasedDirectory } from "../src/leased-directory.ts";

const entry = (name: string, reach = ""): DiscoveryEntry => ({
  network: "ab".repeat(32),
  node: "cd".repeat(16),
  key: "ef".repeat(32),
  name,
  networkName: "",
  info: new Uint8Array(0),
  from: "192.0.2.1",
  since: 0,
  nearby: true,
  reach,
  reachUntil: reach ? Number.MAX_SAFE_INTEGER : 0,
});

// leased is a directory over a store that outlives it, as the directory
// object's storage does; reload makes a new one over the same store, as the
// object coming back into memory does.
function leased() {
  const clock = { now: 1_000 };
  const kept = new Map<string, Kept>();
  const store = {
    held: (s: string, k: Kept) => kept.set(s, k),
    renewed: (s: string, expires: number) => kept.set(s, { ...kept.get(s)!, expires }),
    dropped: (s: string) => kept.delete(s),
  };
  const make = () => new LeasedDirectory(new MemoryDiscoveryDirectory(), store, () => clock.now);
  const reload = () => {
    const d = make();
    d.load([...kept]);
    return d;
  };
  return { clock, kept, d: make(), reload };
}

const names = async (d: LeasedDirectory) =>
  (await d.nearby("192.0.2.1", "address")).map((n) => n.name);

test("a listing lapses unless its Network object renews its lease, and its store forgets it", async () => {
  const { clock, kept, d } = leased();
  expect(await d.put("a", entry("A", "ABCD2345"), clock.now)).toBe("ok");
  expect(await d.put("b", entry("B"), clock.now)).toBe("ok");
  expect([...kept.keys()]).toEqual(["a", "b"]);
  clock.now += LEASE_MS - 1;
  await d.renew(["a", "unknown"]);
  clock.now += 1;
  expect(await names(d)).toEqual(["A"]);
  expect([...kept.keys()]).toEqual(["a"]);
  clock.now += LEASE_MS;
  expect(await d.reach("ABCD2345", clock.now)).toBeUndefined();
  expect(kept.size).toBe(0);
});

test("withdrawn and dropped listings leave the store; a collision changes nothing", async () => {
  const { clock, kept, d } = leased();
  await d.put("a", entry("A", "ABCD2345"), clock.now);
  expect(await d.put("b", entry("B", "ABCD2345"), clock.now)).toBe("collision");
  expect([...kept.keys()]).toEqual(["a"]);
  await d.put("a", undefined, clock.now);
  expect(kept.size).toBe(0);
  await d.put("b", entry("B", "ABCD2345"), clock.now);
  await d.drop("b");
  expect(kept.size).toBe(0);
  expect(await names(d)).toEqual([]);
});

test("a reload keeps each listing's lease as it was, renewals included, and drops the lapsed ones", async () => {
  const { clock, kept, d, reload } = leased();
  await d.put("a", entry("A"), clock.now);
  await d.put("b", entry("B"), clock.now);
  clock.now += LEASE_MS / 2;
  await d.renew(["b"]);
  // Reloaded within the leases, both are held, on the leases they had.
  expect(await names(reload())).toEqual(["A", "B"]);
  clock.now += LEASE_MS / 2;
  // Past a's lease, which was never renewed, a reload drops it from the
  // store; b's renewal outlives the reload.
  const again = reload();
  expect(await names(again)).toEqual(["B"]);
  expect([...kept.keys()]).toEqual(["b"]);
  // Reloads alone renew nothing.
  for (let i = 0; i < 4; i++) {
    clock.now += LEASE_MS / 4;
    reload();
  }
  expect(await names(reload())).toEqual([]);
  expect(kept.size).toBe(0);
});

test("a Network object renews at most as many sessions as the directory holds listings", async () => {
  const d = new LeasedDirectory(new MemoryDiscoveryDirectory({ maxEntries: 2 }));
  await expect(d.renew(["a", "b", "c"])).rejects.toThrow();
  await d.renew(["a", "b"]);
});
