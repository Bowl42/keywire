import { describe, expect, test, vi } from "vitest";
import { indexedDBStore, memoryStore, type StoredRow, storeConformance } from "./store.ts";

describe("memoryStore conformance", () => {
  for (const [name, run] of Object.entries(
    storeConformance(async () => memoryStore(), { persistent: false }),
  ))
    test(name, run);
});

const run = crypto.randomUUID();
const idb = typeof indexedDB !== "undefined";

describe.runIf(idb)("indexedDBStore conformance", () => {
  for (const [name, c] of Object.entries(
    storeConformance(async (place) => indexedDBStore(`keywire-state-${run}-${place}`)),
  ))
    test(name, c);
});

const row = (id: string): StoredRow => ({
  id,
  data: Uint8Array.of(1),
  deleted: false,
  stamp: { timeMs: 1, counter: 0, writer: new Uint8Array(32).fill(1) },
});

test.runIf(idb)(
  "IndexedDBAbortKeepsNothing: an aborted write keeps none of its changes",
  async () => {
    const s = indexedDBStore(`keywire-state-${run}-abort`);
    try {
      await s.write([{ collection: "a", put: row("x") }]);
      const put = IDBObjectStore.prototype.put;
      let calls = 0;
      const spy = vi.spyOn(IDBObjectStore.prototype, "put").mockImplementation(function (
        this: IDBObjectStore,
        ...args: Parameters<IDBObjectStore["put"]>
      ) {
        if (++calls === 2) throw new DOMException("no room", "QuotaExceededError");
        return put.apply(this, args);
      });
      try {
        await expect(
          s.write([
            { collection: "a", put: row("y") },
            { collection: "a", put: row("z") },
          ]),
        ).rejects.toThrow(/no room/);
      } finally {
        spy.mockRestore();
      }
      expect((await s.load("a", 10, 100)).map((r) => r.id)).toEqual(["x"]);
    } finally {
      await s.close();
    }
  },
);

test("a closed memoryStore refuses every call", async () => {
  const s = memoryStore();
  await s.close();
  await expect(s.load("a", 1, 1)).rejects.toThrow(/closed/);
  await expect(s.write([])).rejects.toThrow(/closed/);
});
