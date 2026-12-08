import { describe, expect, test } from "vitest";
import { Forbidden, Indeterminate, NotReady, StateFull, Stopped } from "./errors.ts";
import { State, type StateOptions } from "./state.ts";
import { memoryStore, type Store, type StoreChange, type StoredRow } from "./store.ts";
import { attachDevice, connect, type Device, device, fromText, text } from "./test-links.ts";

const fast = { debounceMs: 5 };
const owners = (name = "settings"): StateOptions => ({
  ...fast,
  collections: [{ name }],
});
const admitted = (name = "notes"): StateOptions => ({
  ...fast,
  collections: [{ name, participants: "admitted" }],
});

const value = (d: Device, c: string, id: string) => {
  const r = d.state.get(c, id);
  return r && fromText.decode(r.data);
};

const put = (d: Device, c: string, id: string, v: string) =>
  d.state.update((tx) => tx.put(c, id, text.encode(v)));

// recording wraps a store, recording every write and failing those fail
// says to.
function recording(inner: Store = memoryStore()) {
  const writes: StoreChange[][] = [];
  let fail: ((c: StoreChange[]) => Error | undefined) | undefined;
  let loadGate: Promise<void> | undefined;
  const store: Store = {
    load: async (c, n, b) => {
      await loadGate;
      return inner.load(c, n, b);
    },
    write: async (changes) => {
      const e = fail?.(changes);
      if (e) throw e;
      writes.push(changes);
      await inner.write(changes);
    },
    close: () => inner.close(),
  };
  return {
    store,
    writes,
    failWith: (f: typeof fail) => {
      fail = f;
    },
    gate: () => {
      const g = Promise.withResolvers<void>();
      loadGate = g.promise;
      return () => {
        loadGate = undefined;
        g.resolve();
      };
    },
  };
}

const row = (id: string, data = "x"): StoredRow => ({
  id,
  data: text.encode(data),
  deleted: false,
  stamp: { timeMs: Date.now(), counter: 0, writer: new Uint8Array(32).fill(9) },
});

describe("shared collections", () => {
  test("two owners converge, both ways, deletions included", async () => {
    const a = await device(owners(), "owner");
    const b = await device(owners(), "owner");
    await Promise.all([a.state.ready(), b.state.ready()]);
    expect(a.state.synced("settings")).toBe(true);
    const c = connect(a, b);
    try {
      await put(a, "settings", "theme", "dark");
      await expect.poll(() => value(b, "settings", "theme")).toBe("dark");
      await put(b, "settings", "theme", "light");
      await expect.poll(() => value(a, "settings", "theme")).toBe("light");
      await b.state.update((tx) => tx.delete("settings", "theme"));
      await expect.poll(() => value(a, "settings", "theme")).toBeUndefined();
      expect([...a.state.rows("settings")]).toEqual([]);
    } finally {
      c.end();
    }
  });

  test("a member syncs an admitted collection with an owner, giving only its own writes", async () => {
    const owner = await device(admitted(), "owner");
    const member = await device(admitted(), "member");
    await Promise.all([owner.state.ready(), member.state.ready()]);
    expect(member.state.synced("notes")).toBe(false);
    const c = connect(member, owner);
    try {
      await put(member, "notes", "n1", "from the member");
      await expect.poll(() => value(owner, "notes", "n1")).toBe("from the member");
      await put(owner, "notes", "n2", "from the owner");
      await expect.poll(() => value(member, "notes", "n2")).toBe("from the owner");
      await expect.poll(() => member.state.synced("notes")).toBe(true);
    } finally {
      c.end();
    }
  });

  test("OwnersCollectionStaysOffMembers, MemberWriteToOwnersForbidden", async () => {
    const owner = await device(owners("secret"), "owner");
    const member = await device(owners("secret"), "member");
    await Promise.all([owner.state.ready(), member.state.ready()]);
    await put(owner, "secret", "k", "v");
    expect(() => member.state.get("secret", "k")).toThrow(Forbidden);
    await expect(put(member, "secret", "k", "mine")).rejects.toThrow(Forbidden);
    const c = connect(owner, member);
    try {
      await new Promise((r) => setTimeout(r, 50));
      // No exchange carries an owners collection to a member.
      expect(c.opened.a).toBe(0);
      expect(() => member.state.get("secret", "k")).toThrow(Forbidden);
    } finally {
      c.end();
    }
  });

  test("DisjointDeclarationsSyncTheIntersection, EmptyIntersection", async () => {
    const a = await device({ ...fast, collections: [{ name: "x" }, { name: "y" }] }, "owner");
    const b = await device({ ...fast, collections: [{ name: "y" }, { name: "z" }] }, "owner");
    const e = await device({ ...fast, collections: [{ name: "w" }] }, "owner");
    await Promise.all([a.state.ready(), b.state.ready(), e.state.ready()]);
    await put(a, "x", "k", "x of a");
    await put(a, "y", "k", "y of a");
    await put(b, "z", "k", "z of b");
    const c = connect(a, b);
    const d = connect(e, a);
    try {
      await expect.poll(() => value(b, "y", "k")).toBe("y of a");
      expect(value(a, "x", "k")).toBe("x of a");
      expect(() => a.state.get("z", "k")).toThrow(RangeError);
      await expect.poll(() => b.state.synced("y")).toBe(true);
      // e and a share nothing: the exchange completes empty.
      await put(e, "w", "k", "w of e");
      await new Promise((r) => setTimeout(r, 30));
      expect(value(e, "w", "k")).toBe("w of e");
    } finally {
      c.end();
      d.end();
    }
  });

  test("AsymmetricLimitsKeepOwnBounds: an entry past only the receiver's limits is left", async () => {
    const a = await device(
      { ...fast, collections: [{ name: "s", limits: { maxValue: 1000 } }] },
      "owner",
    );
    const b = await device(
      { ...fast, collections: [{ name: "s", limits: { maxValue: 10 } }] },
      "owner",
    );
    await Promise.all([a.state.ready(), b.state.ready()]);
    await put(a, "s", "big", "x".repeat(100));
    await put(a, "s", "small", "ok");
    const c = connect(a, b);
    try {
      await expect.poll(() => value(b, "s", "small")).toBe("ok");
      expect(value(b, "s", "big")).toBeUndefined();
    } finally {
      c.end();
    }
  });

  test("a large value travels alone in its batch", async () => {
    const opts = {
      ...fast,
      limits: { maxValue: 256 << 10 },
      collections: [{ name: "s", limits: { maxValue: 200 << 10, maxBytes: 4 << 20 } }],
    };
    const a = await device(opts, "owner");
    const b = await device(opts, "owner");
    await Promise.all([a.state.ready(), b.state.ready()]);
    const large = new Uint8Array(150 << 10).map((_, i) => i % 251);
    await a.state.update((tx) => {
      tx.put("s", "large", large);
      for (let i = 0; i < 100; i++) tx.put("s", `k${i}`, text.encode(String(i)));
    });
    const c = connect(a, b);
    try {
      await expect.poll(() => b.state.get("s", "large")?.data.length).toBe(large.length);
      expect(b.state.get("s", "large")?.data).toEqual(large);
      await expect.poll(() => [...b.state.rows("s")].length).toBe(101);
    } finally {
      c.end();
    }
  });

  test("rows come in order of their ids' bytes, and watchers see each change", async () => {
    const a = await device(owners(), "owner");
    await a.state.ready();
    const seen: string[] = [];
    const un = a.state.watch("settings", (c) => {
      seen.push(...c.upserted.map((r) => `+${r.id}`), ...c.removed.map((id) => `-${id}`));
    });
    await a.state.update((tx) => {
      for (const id of ["é", "z", "a", "日本", "Z"]) tx.put("settings", id, text.encode(id));
    });
    expect([...a.state.rows("settings")].map((r) => r.id)).toEqual(["Z", "a", "z", "é", "日本"]);
    await a.state.update((tx) => tx.delete("settings", "a"));
    un();
    await put(a, "settings", "q", "after");
    expect(seen).toEqual(["+é", "+z", "+a", "+日本", "+Z", "-a"]);
    const r = a.state.get("settings", "q")!;
    expect(r.stamp?.writer).toEqual(a.key);
    expect(r.version).toBeGreaterThan(0n);
  });
});

describe("shared writes", () => {
  test("are checked against the collection's limits, allow, and the update's bounds", async () => {
    const a = await device(
      {
        ...fast,
        limits: { txRows: 3 },
        collections: [
          {
            name: "s",
            limits: { maxEntries: 2, maxID: 4, maxValue: 4 },
            allow: (_w, id) => id !== "no",
          },
        ],
      },
      "owner",
    );
    await a.state.ready();
    await expect(put(a, "s", "toolong", "v")).rejects.toThrow(RangeError);
    await expect(put(a, "s", "k", "12345")).rejects.toThrow(RangeError);
    await expect(put(a, "s", "", "v")).rejects.toThrow(RangeError);
    await expect(put(a, "s", "a\tb", "v")).rejects.toThrow(RangeError);
    await expect(put(a, "s", "no", "v")).rejects.toThrow(Forbidden);
    await put(a, "s", "a", "1");
    await put(a, "s", "b", "2");
    await expect(put(a, "s", "c", "3")).rejects.toThrow(StateFull);
    // TxStagingBounded: an update writing past txRows commits nothing.
    await expect(
      a.state.update((tx) => {
        for (let i = 0; i < 4; i++) tx.put("s", "a", text.encode(String(i)));
      }),
    ).rejects.toThrow(StateFull);
    expect(value(a, "s", "a")).toBe("1");
    // A function that throws commits nothing.
    await expect(
      a.state.update((tx) => {
        tx.put("s", "a", text.encode("9"));
        throw new Error("no");
      }),
    ).rejects.toThrow("no");
    expect(value(a, "s", "a")).toBe("1");
    // Tx.get sees the update's own writes.
    await a.state.update((tx) => {
      tx.put("s", "a", text.encode("7"));
      expect(fromText.decode(tx.get("s", "a"))).toBe("7");
      tx.delete("s", "a");
      expect(tx.get("s", "a")).toBeUndefined();
    });
    expect(value(a, "s", "a")).toBeUndefined();
    await expect(a.state.update((async () => {}) as never)).rejects.toThrow(TypeError);
  });

  test("PayloadCopiedOnAccept for updates: a write keeps its own copy", async () => {
    const a = await device(owners(), "owner");
    await a.state.ready();
    const big = new Uint8Array(1 << 16);
    const view = big.subarray(0, 3);
    view.set([1, 2, 3]);
    await a.state.update((tx) => tx.put("settings", "k", view));
    view[0] = 9;
    const got = a.state.get("settings", "k")!.data;
    expect(got).toEqual(Uint8Array.of(1, 2, 3));
    // SmallViewDoesNotRetainBuffer.
    expect(got.buffer.byteLength).toBe(3);
  });

  test("TxEndsWithItsUpdate: a kept Tx changes neither the store nor the replica", async () => {
    const r = recording();
    const a = await device({ ...owners(), store: r.store }, "owner");
    await a.state.ready();
    const gate = Promise.withResolvers<void>();
    const write = r.store.write;
    r.store.write = async (c) => {
      await gate.promise;
      return write(c);
    };
    let late: unknown;
    const done = a.state.update((tx) => {
      tx.put("settings", "a", text.encode("1"));
      queueMicrotask(() => {
        try {
          tx.put("settings", "b", text.encode("late"));
        } catch (e) {
          late = e;
        }
      });
    });
    await new Promise((ok) => setTimeout(ok, 10));
    gate.resolve();
    await done;
    expect(late).toBeInstanceOf(Error);
    expect(value(a, "settings", "b")).toBeUndefined();
    expect(r.writes.flat().map((c) => ("put" in c ? c.put.id : ""))).toEqual(["a"]);
  });

  test("waiting updates are bounded", async () => {
    const r = recording();
    const a = await device({ ...owners(), store: r.store, maxWaitingUpdates: 1 }, "owner");
    await a.state.ready();
    const gate = Promise.withResolvers<void>();
    const write = r.store.write;
    r.store.write = async (c) => {
      await gate.promise;
      return write(c);
    };
    const first = put(a, "settings", "a", "1");
    const second = put(a, "settings", "b", "2");
    await expect(put(a, "settings", "c", "3")).rejects.toThrow(StateFull);
    gate.resolve();
    await Promise.all([first, second]);
  });

  test("an update whose store write fails applies nothing; IndeterminateStopsState", async () => {
    const r = recording();
    const a = await device({ ...owners(), store: r.store }, "owner");
    await a.state.ready();
    r.failWith(() => new Error("disk full"));
    await expect(put(a, "settings", "k", "v")).rejects.toThrow("disk full");
    expect(value(a, "settings", "k")).toBeUndefined();
    r.failWith(() => new Indeterminate());
    await expect(put(a, "settings", "k", "v")).rejects.toThrow(Indeterminate);
    expect(() => a.state.get("settings", "k")).toThrow(Stopped);
    await expect(put(a, "settings", "k", "v")).rejects.toThrow(Stopped);
    // Reopened, it serves what the store actually holds.
    r.failWith(undefined);
    const again = await device({ ...owners(), store: r.store }, "owner");
    await again.state.ready();
    expect(value(again, "settings", "k")).toBeUndefined();
  });

  test("a State keeps its rows across reopening, past a clock that stepped back", async () => {
    const store = memoryStore();
    const keep = { close: async () => {} };
    const s: Store = { load: store.load, write: store.write, ...keep };
    const a = await device({ ...owners(), store: s }, "owner");
    await a.state.ready();
    await put(a, "settings", "k", "v");
    await a.state.close();
    const b = await device({ ...owners(), store: s, nowMs: () => 1 }, "owner");
    await b.state.ready();
    expect(value(b, "settings", "k")).toBe("v");
    // A new write still wins: it is clocked past every row held.
    await put(b, "settings", "k", "w");
    expect(value(b, "settings", "k")).toBe("w");
  });
});

test("syncs every intervalMs between two owners only, and a debounce after each change", async () => {
  const opts: StateOptions = {
    debounceMs: 5,
    intervalMs: 1000,
    collections: [{ name: "n", participants: "admitted" }],
  };
  const a = await device(opts, "owner");
  const b = await device(opts, "owner");
  const m = await device(opts, "member");
  await Promise.all([a.state.ready(), b.state.ready(), m.state.ready()]);
  const ab = connect(a, b);
  const am = connect(a, m);
  try {
    await expect.poll(() => ab.opened.a).toBe(1);
    // Two more intervals: polled, as a stalled runner's ticks come late.
    await expect.poll(() => ab.opened.a, { timeout: 6_000 }).toBeGreaterThanOrEqual(3);
    expect(am.opened.a).toBe(1);
    // A change syncs every connection, a debounce later.
    await put(a, "n", "k", "v");
    await expect.poll(() => am.opened.a).toBe(2);
    await expect.poll(() => value(m, "n", "k")).toBe("v");
  } finally {
    ab.end();
    am.end();
  }
  const ended = ab.opened.a;
  await new Promise((r) => setTimeout(r, 1200));
  expect(ab.opened.a).toBe(ended);
}, 15_000);

test("syncs once per device: not on an extra path to it", async () => {
  const opts: StateOptions = {
    debounceMs: 5,
    collections: [{ name: "n", participants: "admitted" }],
  };
  const a = await device(opts, "member");
  const b = await device(opts, "owner");
  await Promise.all([a.state.ready(), b.state.ready()]);
  const primary = connect(a, b);
  const extra = connect(a, b, { primary: () => false });
  try {
    await expect.poll(() => primary.opened.a).toBe(1);
    await put(a, "n", "k", "v");
    await expect.poll(() => primary.opened.a).toBe(2);
    await expect.poll(() => value(b, "n", "k")).toBe("v");
    expect(extra.opened.a).toBe(0);
  } finally {
    primary.end();
    extra.end();
  }
});

test("a change on its way when the primary link ends is synced on the next", async () => {
  const opts: StateOptions = {
    debounceMs: 5,
    collections: [{ name: "n", participants: "admitted" }],
  };
  const a = await device(opts, "member");
  const b = await device(opts, "owner");
  await Promise.all([a.state.ready(), b.state.ready()]);
  let first = true;
  const primary = connect(a, b, { primary: () => first });
  const next = connect(a, b, { primary: () => !first });
  try {
    await expect.poll(() => primary.opened.a).toBe(1);
    // The primary link ends as it opens the change's exchange.
    const open = primary.ab.openStream;
    (primary.ab as { openStream: typeof open }).openStream = (o) => {
      const st = open(o);
      queueMicrotask(() => {
        first = false;
        primary.end();
      });
      return st;
    };
    await put(a, "n", "k", "v");
    await expect.poll(() => value(b, "n", "k")).toBe("v");
    expect(next.opened.a).toBe(1);
  } finally {
    primary.end();
    next.end();
  }
});

describe("roles and readiness", () => {
  test("SharedClosedUntilAttach, SecondAttachFails", async () => {
    const d = await device(owners(), "owner", false);
    expect(() => d.state.get("settings", "k")).toThrow(NotReady);
    await expect(put(d, "settings", "k", "v")).rejects.toThrow(NotReady);
    attachDevice(d);
    await d.state.ready();
    await put(d, "settings", "k", "v");
    expect(() => attachDevice(d)).toThrow(/once/);
  });

  test("NonOwnerDiscardsBeforeLoad, MemberOpensWithoutOwnersRows", async () => {
    const r = recording();
    await r.store.write([
      { collection: "settings", put: row("k") },
      { collection: "notes", put: row("n") },
    ]);
    r.writes.length = 0;
    const m = await device(
      {
        ...fast,
        store: r.store,
        collections: [{ name: "settings" }, { name: "notes", participants: "admitted" }],
      },
      "member",
    );
    await m.state.ready();
    expect(r.writes).toEqual([[{ collection: "settings", discard: true }]]);
    expect(await memoryLoad(r.store, "settings")).toEqual([]);
    expect(value(m, "notes", "n")).toBe("x");
    expect(() => m.state.get("settings", "k")).toThrow(Forbidden);
  });

  test("DemotedOwnerDropsOwnersCollections, DemotedOfflineDiscards, DiscardWritesNoTombstones", async () => {
    const r = recording();
    const a = await device({ ...owners(), store: r.store }, "owner");
    await a.state.ready();
    await put(a, "settings", "k", "v");
    const removed: string[] = [];
    a.state.watch("settings", (c) => removed.push(...c.removed));
    r.writes.length = 0;
    a.setRole("member");
    await Promise.resolve();
    await Promise.resolve();
    // Closed at once, before the discard is written.
    expect(() => a.state.get("settings", "k")).toThrow(Forbidden);
    expect(removed).toEqual(["k"]);
    await expect.poll(() => r.writes.length).toBe(1);
    expect(r.writes[0]).toEqual([{ collection: "settings", discard: true }]);
    expect(await memoryLoad(r.store, "settings")).toEqual([]);
    // Promoted again, it starts the collection empty.
    a.setRole("owner");
    await expect.poll(() => a.state.synced("settings")).toBe(true);
    expect([...a.state.rows("settings")]).toEqual([]);
  });

  test("OwnerMemberOwnerDiscards: a coalesced demotion and promotion still discards", async () => {
    const r = recording();
    const a = await device({ ...owners(), store: r.store }, "owner");
    await a.state.ready();
    await put(a, "settings", "k", "v");
    a.setRole("member");
    a.setRole("owner");
    await expect.poll(() => r.writes.some((w) => "discard" in w[0]!)).toBe(true);
    await expect.poll(() => a.state.synced("settings")).toBe(true);
    expect(value(a, "settings", "k")).toBeUndefined();
  });

  test("DemotionDuringLoadDiscardsLoad, LateLoadDoesNotReopenClosed", async () => {
    const r = recording();
    await r.store.write([{ collection: "settings", put: row("k") }]);
    const open = r.gate();
    const a = await device({ ...owners(), store: r.store }, "owner");
    a.setRole("member");
    open();
    await a.state.ready();
    expect(() => a.state.get("settings", "k")).toThrow(Forbidden);
    expect(await memoryLoad(r.store, "settings")).toEqual([]);
  });

  test("OwnerMemberOwnerDuringLoadDiscardsLoad, PromotionLoadRevalidated", async () => {
    const r = recording();
    await r.store.write([{ collection: "settings", put: row("k") }]);
    const open = r.gate();
    const a = await device({ ...owners(), store: r.store }, "owner");
    a.setRole("member");
    a.setRole("owner");
    open();
    await a.state.ready();
    // The load the demotion outdated is not published: the rows held
    // before it are gone.
    expect(value(a, "settings", "k")).toBeUndefined();
    expect(await memoryLoad(r.store, "settings")).toEqual([]);
  });

  test("FailedDiscardStopsState", async () => {
    const r = recording();
    const a = await device({ ...owners(), store: r.store }, "owner");
    await a.state.ready();
    await put(a, "settings", "k", "v");
    r.failWith((c) => ("discard" in c[0]! ? new Error("cannot discard") : undefined));
    a.setRole("member");
    await expect.poll(() => a.state.stopped).toBeDefined();
    expect(() => a.state.get("settings", "k")).toThrow(Stopped);
  });

  test("FeedEndStopsState", async () => {
    const a = await device(owners(), "owner");
    await a.state.ready();
    a.feeds.end();
    expect(() => a.state.get("settings", "k")).toThrow(Stopped);
    await expect(put(a, "settings", "k", "v")).rejects.toThrow(Stopped);
  });

  test("TSReadyRejectsOnClose, LoadAfterCloseDoesNotOpen", async () => {
    const r = recording();
    const open = r.gate();
    const a = await device({ ...owners(), store: r.store }, "owner");
    const closed = a.state.close();
    open();
    await closed;
    await expect(a.state.ready()).rejects.toThrow(Stopped);
    expect(() => a.state.get("settings", "k")).toThrow(Stopped);
  });

  test("TSReadyRejectsOnInitFailure", async () => {
    const s: Store = {
      ...memoryStore(),
      load: async () => Promise.reject(new Error("unreadable")),
    };
    const a = await device({ ...owners(), store: s }, "owner");
    await expect(a.state.ready()).rejects.toThrow(Stopped);
  });

  test("TSSharedStreamBeforeReadyRefused, TSReadySyncsCurrentConnections", async () => {
    const r = recording();
    const a = await device(owners(), "owner");
    await a.state.ready();
    await put(a, "settings", "k", "from a");
    const open = r.gate();
    const b = await device({ ...owners(), store: r.store }, "owner");
    const gone = await device(owners(), "owner");
    // a dials b, whose State is not ready: b refuses the only exchange.
    const c = connect(a, b);
    const ended = connect(gone, b);
    ended.end();
    try {
      await expect.poll(() => c.opened.a).toBe(1);
      await new Promise((r) => setTimeout(r, 30));
      open();
      await b.state.ready();
      // Ready, b opens an exchange on the connection still current.
      await expect.poll(() => value(b, "settings", "k")).toBe("from a");
      expect(c.opened.b).toBeGreaterThan(0);
      expect(ended.opened.b).toBe(0);
    } finally {
      c.end();
    }
  });
});

async function memoryLoad(s: Store, c: string): Promise<string[]> {
  return (await s.load(c, 1 << 20, 1 << 30)).map((r) => r.id);
}

test("State.open checks its options strictly", async () => {
  const bad: Partial<StateOptions>[] = [
    { service: 15 },
    { service: 256 },
    { debounceMs: 0 },
    { maxRemotes: 0 },
    { limits: { maxName: 0 } },
    { limits: { pageBytes: 1023 } },
    { collections: [{ name: "a" }, { name: "a" }] },
    { collections: [{ name: "" }] },
    { collections: [{ name: "a", participants: "all" as never }] },
    { collections: [{ name: "a", limits: { maxValue: 0 } }] },
    { collections: [{ name: "a", limits: { maxSkewMs: 31 * 86_400_000 } }] },
    { limits: { maxCollections: 1 }, collections: [{ name: "a" }, { name: "b" }] },
  ];
  for (const b of bad)
    await expect(State.open({ collections: [], ...b }), JSON.stringify(b)).rejects.toThrow(
      RangeError,
    );
  const s = await State.open({ collections: [], service: 200 });
  expect(s.extension().service).toBe(200);
});
