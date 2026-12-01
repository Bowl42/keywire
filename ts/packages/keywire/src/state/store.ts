// Stores of a TypeScript State: they keep shared collections only, and
// hold no policy (spec/state.md, 3.2 and 4).
import { StateFull } from "./errors.ts";
import { utf8Len } from "./shared.ts";

// Stamp is a shared row's write clock and writer.
export interface Stamp {
  timeMs: number;
  counter: number;
  // writer is the writing device's 32-byte static key.
  writer: Uint8Array;
}

// StoredRow is one shared row as a store keeps it.
export interface StoredRow {
  id: string;
  data: Uint8Array;
  deleted: boolean;
  stamp: Stamp;
}

export type StoreChange =
  | { collection: string; put: StoredRow }
  | { collection: string; purge: string }
  // discard drops every row of the collection, locally: no tombstones.
  | { collection: string; discard: true };

// Store keeps a State's shared collections.
export interface Store {
  // load returns the rows of collection; it refuses (throws StateFull)
  // more than maxEntries rows or maxBytes of ids and data before holding
  // them.
  load(collection: string, maxEntries: number, maxBytes: number): Promise<StoredRow[]>;
  // write keeps every change or none. A write that may or may not have kept
  // them throws Indeterminate.
  write(changes: StoreChange[]): Promise<void>;
  close(): Promise<void>;
}

const copyRow = (r: StoredRow): StoredRow => ({
  id: r.id,
  data: new Uint8Array(r.data),
  deleted: r.deleted,
  stamp: {
    timeMs: r.stamp.timeMs,
    counter: r.stamp.counter,
    writer: new Uint8Array(r.stamp.writer),
  },
});

function checkChange(c: StoreChange): void {
  if (typeof c?.collection !== "string")
    throw new TypeError("keywire: a change names its collection");
  if ("put" in c) {
    const r = c.put;
    if (
      typeof r?.id !== "string" ||
      !(r.data instanceof Uint8Array) ||
      typeof r.deleted !== "boolean" ||
      !Number.isSafeInteger(r.stamp?.timeMs) ||
      !Number.isSafeInteger(r.stamp?.counter) ||
      !(r.stamp?.writer instanceof Uint8Array)
    )
      throw new TypeError("keywire: a put change holds a stored row");
  } else if ("purge" in c) {
    if (typeof c.purge !== "string") throw new TypeError("keywire: a purge change names its id");
  } else if (!("discard" in c) || c.discard !== true) {
    throw new TypeError("keywire: a change is a put, a purge or a discard");
  }
}

// loadBounded holds rows one by one, refusing past maxEntries rows or
// maxBytes of ids and data before holding more.
function bounded(maxEntries: number, maxBytes: number): (r: StoredRow) => void {
  let n = 0;
  let bytes = 0;
  return (r) => {
    n++;
    bytes += utf8Len(r.id) + r.data.length;
    if (n > maxEntries || bytes > maxBytes)
      throw new StateFull("the store holds more of a collection than its limits allow");
  };
}

// memoryStore keeps rows in memory, for as long as the store is open.
export function memoryStore(): Store {
  let rows: Map<string, Map<string, StoredRow>> | undefined = new Map();
  const open = () => {
    if (!rows) throw new Error("keywire: the store is closed");
    return rows;
  };
  return {
    load: async (collection, maxEntries, maxBytes) => {
      const hold = bounded(maxEntries, maxBytes);
      const out: StoredRow[] = [];
      for (const r of open().get(collection)?.values() ?? []) {
        hold(r);
        out.push(copyRow(r));
      }
      return out;
    },
    write: async (changes) => {
      const held = open();
      for (const c of changes) checkChange(c);
      for (const c of changes) {
        if ("put" in c) {
          let m = held.get(c.collection);
          if (!m) {
            m = new Map();
            held.set(c.collection, m);
          }
          m.set(c.put.id, copyRow(c.put));
        } else if ("purge" in c) held.get(c.collection)?.delete(c.purge);
        else held.delete(c.collection);
      }
    },
    close: async () => {
      rows = undefined;
    },
  };
}

const ROWS = "rows";

interface Kept {
  collection: string;
  id: string;
  data: Uint8Array;
  deleted: boolean;
  timeMs: number;
  counter: number;
  writer: Uint8Array;
}

// indexedDBStore keeps rows in the browser's IndexedDB, in a database of
// its own named name: write is one transaction, and an aborted transaction
// rejects and keeps nothing.
export function indexedDBStore(name: string): Store {
  let db: Promise<IDBDatabase> | undefined;
  let closed = false;
  const open = (): Promise<IDBDatabase> => {
    if (closed) return Promise.reject(new Error("keywire: the store is closed"));
    db ??= new Promise<IDBDatabase>((resolve, reject) => {
      const req = indexedDB.open(name, 1);
      req.onupgradeneeded = () =>
        req.result.createObjectStore(ROWS, { keyPath: ["collection", "id"] });
      req.onsuccess = () => {
        req.result.onversionchange = () => req.result.close();
        resolve(req.result);
      };
      req.onerror = () => reject(req.error);
    });
    return db;
  };
  const range = (collection: string) => IDBKeyRange.bound([collection], [collection, []]);
  return {
    load: async (collection, maxEntries, maxBytes) => {
      const d = await open();
      const hold = bounded(maxEntries, maxBytes);
      return new Promise<StoredRow[]>((resolve, reject) => {
        const tx = d.transaction(ROWS, "readonly");
        const out: StoredRow[] = [];
        let failed: unknown;
        const req = tx.objectStore(ROWS).openCursor(range(collection));
        req.onsuccess = () => {
          const cur = req.result;
          if (!cur) return;
          const k = cur.value as Kept;
          const row: StoredRow = {
            id: k.id,
            data: k.data,
            deleted: k.deleted,
            stamp: { timeMs: k.timeMs, counter: k.counter, writer: k.writer },
          };
          try {
            hold(row);
          } catch (e) {
            failed = e;
            tx.abort();
            return;
          }
          out.push(row);
          cur.continue();
        };
        tx.oncomplete = () => resolve(out);
        tx.onabort = () =>
          reject(failed ?? tx.error ?? new Error("keywire: the store read aborted"));
      });
    },
    write: async (changes) => {
      for (const c of changes) checkChange(c);
      const d = await open();
      await new Promise<void>((resolve, reject) => {
        const tx = d.transaction(ROWS, "readwrite");
        const s = tx.objectStore(ROWS);
        let failed: unknown;
        tx.oncomplete = () => resolve();
        tx.onabort = () =>
          reject(failed ?? tx.error ?? new Error("keywire: the store write aborted"));
        try {
          for (const c of changes) {
            if ("put" in c) {
              const r = c.put;
              const k: Kept = {
                collection: c.collection,
                id: r.id,
                data: new Uint8Array(r.data),
                deleted: r.deleted,
                timeMs: r.stamp.timeMs,
                counter: r.stamp.counter,
                writer: new Uint8Array(r.stamp.writer),
              };
              s.put(k);
            } else if ("purge" in c) s.delete([c.collection, c.purge]);
            else s.delete(range(c.collection));
          }
        } catch (e) {
          // A request that could not be made keeps none of the others.
          failed = e;
          tx.abort();
        }
      });
    },
    close: async () => {
      closed = true;
      const d = db;
      db = undefined;
      (await d)?.close();
    },
  };
}

const enc = new TextEncoder();
const writer = (n: number) => {
  const w = new Uint8Array(32);
  w[0] = n;
  return w;
};
const row = (id: string, data: string, timeMs = 1, deleted = false): StoredRow => ({
  id,
  data: enc.encode(data),
  deleted,
  stamp: { timeMs, counter: 0, writer: writer(1) },
});

function check(ok: boolean, what: string): void {
  if (!ok) throw new Error(`keywire: store conformance: ${what}`);
}

const same = (a: StoredRow[], b: StoredRow[]) => {
  const key = (r: StoredRow) =>
    JSON.stringify([
      r.id,
      Array.from(r.data),
      r.deleted,
      r.stamp.timeMs,
      r.stamp.counter,
      Array.from(r.stamp.writer),
    ]);
  const x = a.map(key).sort();
  const y = b.map(key).sort();
  return x.length === y.length && x.every((k, i) => k === y[i]);
};

async function rejects(p: Promise<unknown>): Promise<boolean> {
  try {
    await p;
    return false;
  } catch {
    return true;
  }
}

// storeConformance is the cases every Store keeps, as named async
// functions for any test runner. open(place) opens the store under test
// at place, a name each case gives its own: empty the first time, and
// again what it holds when opened at the same place after close, unless
// persistent is false, in which case survivesReopen checks nothing.
export function storeConformance(
  open: (place: string) => Promise<Store>,
  opts: { persistent?: boolean } = {},
): Record<string, () => Promise<void>> {
  const out: Record<string, () => Promise<void>> = {};
  for (const [name, c] of Object.entries(conformanceCases(opts.persistent !== false)))
    out[name] = () => c(() => open(name));
  return out;
}

function conformanceCases(
  persistent: boolean,
): Record<string, (open: () => Promise<Store>) => Promise<void>> {
  const big = 1 << 30;
  return {
    loadsWhatWasWritten: async (open) => {
      const s = await open();
      try {
        await s.write([
          { collection: "a", put: row("x", "1") },
          { collection: "a", put: row("y", "2") },
          { collection: "b", put: row("x", "3") },
        ]);
        await s.write([{ collection: "a", put: row("x", "4", 2) }]);
        check(same(await s.load("a", big, big), [row("x", "4", 2), row("y", "2")]), "rows of a");
        check(same(await s.load("b", big, big), [row("x", "3")]), "rows of b");
        check((await s.load("c", big, big)).length === 0, "no rows of c");
      } finally {
        await s.close();
      }
    },
    writeIsAllOrNothing: async (open) => {
      const s = await open();
      try {
        await s.write([{ collection: "a", put: row("x", "1") }]);
        const bad = [
          { collection: "a", put: row("x", "2") },
          { collection: "a", put: row("y", "2") },
          { collection: "a" } as unknown as StoreChange,
        ];
        check(await rejects(s.write(bad)), "a malformed change refused");
        check(same(await s.load("a", big, big), [row("x", "1")]), "nothing of it kept");
      } finally {
        await s.close();
      }
    },
    purgeRemoves: async (open) => {
      const s = await open();
      try {
        await s.write([
          { collection: "a", put: row("x", "", 1, true) },
          { collection: "a", put: row("y", "1") },
        ]);
        await s.write([
          { collection: "a", purge: "x" },
          { collection: "a", purge: "none" },
        ]);
        check(same(await s.load("a", big, big), [row("y", "1")]), "the purged row gone");
      } finally {
        await s.close();
      }
    },
    discardRemovesAll: async (open) => {
      const s = await open();
      try {
        await s.write([
          { collection: "a", put: row("x", "1") },
          { collection: "a", put: row("y", "", 1, true) },
          { collection: "ab", put: row("x", "2") },
          { collection: "b", put: row("x", "3") },
        ]);
        await s.write([{ collection: "a", discard: true }]);
        check((await s.load("a", big, big)).length === 0, "every row of a gone, tombstones too");
        check(same(await s.load("ab", big, big), [row("x", "2")]), "ab untouched");
        check(same(await s.load("b", big, big), [row("x", "3")]), "b untouched");
      } finally {
        await s.close();
      }
    },
    stampsKeptExactly: async (open) => {
      const s = await open();
      try {
        const r: StoredRow = {
          id: "外观 theme",
          data: Uint8Array.of(0, 255, 7),
          deleted: false,
          stamp: { timeMs: Number.MAX_SAFE_INTEGER, counter: 0xffffffff, writer: writer(9) },
        };
        await s.write([{ collection: "a", put: r }]);
        // The store keeps its own copy.
        r.data[0] = 1;
        r.stamp.writer[0] = 1;
        const want = {
          ...r,
          data: Uint8Array.of(0, 255, 7),
          stamp: { ...r.stamp, writer: writer(9) },
        };
        check(same(await s.load("a", big, big), [want]), "stamp and data byte for byte");
      } finally {
        await s.close();
      }
    },
    loadRefusesPastLimits: async (open) => {
      const s = await open();
      try {
        await s.write([
          { collection: "a", put: row("x", "1234") },
          { collection: "a", put: row("y", "1234") },
        ]);
        check((await s.load("a", 2, 10)).length === 2, "within the limits");
        for (const [n, b] of [
          [1, 10],
          [2, 9],
        ] as const) {
          let full = false;
          try {
            await s.load("a", n, b);
          } catch (e) {
            full = e instanceof StateFull;
          }
          check(full, `past ${n} rows or ${b} bytes refused with StateFull`);
        }
      } finally {
        await s.close();
      }
    },
    survivesReopen: async (open) => {
      if (!persistent) return;
      const s = await open();
      await s.write([{ collection: "a", put: row("x", "1") }]);
      await s.close();
      const t = await open();
      try {
        check(same(await t.load("a", big, big), [row("x", "1")]), "rows kept across reopening");
      } finally {
        await t.close();
      }
    },
  };
}
