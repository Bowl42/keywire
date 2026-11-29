import { describe, expect, inject, test, vi } from "vitest";
import { generateSealedKeypair } from "../noise/sealed.ts";
import { fromHex } from "../noise/testutil.ts";
import { KeptDevice } from "./device.ts";
import { indexedDBDeviceStore } from "./indexeddb.ts";
import { pairDevice } from "./pair-device.ts";
import { type DeviceStore, memoryDeviceStore, type StoredDevice } from "./store.ts";

// INTEROP_APP is the application identifier the interop peers use.
const INTEROP_APP = "interop";
const echo = inject("echo");
const network = fromHex(echo.network);

async function stored(url = "ws://192.168.1.2:8080/"): Promise<StoredDevice> {
  return {
    sealed: (await generateSealedKeypair()).sealed,
    network: new Uint8Array(32).fill(1),
    node: new Uint8Array(32).fill(2),
    url,
  };
}

const stores: [string, () => DeviceStore][] = [["memory", memoryDeviceStore]];
if (typeof indexedDB !== "undefined")
  stores.push(["IndexedDB", () => indexedDBDeviceStore(`keywire-test-${Math.random()}`)]);

describe.each(stores)("%s device store", (_name, make) => {
  test("keeps a device and its records together, and forgets them", async () => {
    const store = make();
    expect(await store.load()).toBeUndefined();
    await expect(store.saveRecords([Uint8Array.of(1)])).rejects.toThrow(/no device/);
    const device = await stored();
    await store.save(device, [Uint8Array.of(1), Uint8Array.of(2)]);
    const kept = await store.load();
    expect(kept?.device.url).toBe(device.url);
    expect(kept?.device.network).toEqual(device.network);
    expect(kept?.device.sealed.publicKey).toEqual(device.sealed.publicKey);
    expect(kept?.records).toEqual([Uint8Array.of(1), Uint8Array.of(2)]);
    await store.saveRecords([Uint8Array.of(3)]);
    expect((await store.load())?.records).toEqual([Uint8Array.of(3)]);
    await store.clear();
    expect(await store.load()).toBeUndefined();
  });
});

test.runIf(typeof indexedDB !== "undefined")(
  "IndexedDB gives back only a device as it keeps one",
  async () => {
    const name = `keywire-test-${Math.random()}`;
    const store = indexedDBDeviceStore(name);
    await store.save(await stored(), []);
    const put = async (key: string, value: unknown) => {
      const db = await new Promise<IDBDatabase>((resolve, reject) => {
        const q = indexedDB.open(name, 1);
        q.onsuccess = () => resolve(q.result);
        q.onerror = () => reject(q.error);
      });
      await new Promise((resolve, reject) => {
        const tx = db.transaction("device", "readwrite");
        tx.objectStore("device").put(value, key);
        tx.oncomplete = resolve;
        tx.onabort = () => reject(tx.error);
      });
      db.close();
    };
    const good = await stored();
    for (const [key, value] of [
      ["self", { ...good, url: "http://192.168.1.2/" }],
      ["self", { ...good, network: new Uint8Array(31) }],
      ["self", { ...good, sealed: { kind: "other" } }],
      ["records", [[1, 2]]],
    ] as const) {
      await store.save(good, []);
      await put(key, value);
      await expect(store.load(), key).rejects.toThrow(/not as keywire keeps it/);
    }
  },
);

describe("pairDevice", () => {
  test("pairs with a Node, keeps the device, and runs a Client as what it kept", async () => {
    const store = memoryDeviceStore();
    let code = "";
    const device = await pairDevice(
      { network, node: fromHex(echo.key), url: echo.url, secret: fromHex(echo.invite) },
      {
        app: INTEROP_APP,
        name: "Synthetic browser",
        store,
        onCode: (c) => (code = c),
      },
    );
    expect(code).toMatch(/^\d{6}$/);
    expect(device.standing()).toBe("ok");
    expect(device.url).toBe(echo.url);
    // The roster was pulled: it has more than the pairing's credentials.
    const self = device.keypair.publicKey;
    expect(device.roster.records().length).toBeGreaterThan(
      device.roster.credentials(self, Date.now()).length,
    );
    const reopened = await KeptDevice.open(store);
    expect(reopened?.keypair.publicKey).toEqual(self);
    expect(reopened?.roster.records()).toEqual(device.roster.records());
    const client = reopened!.client({ app: INTEROP_APP, events: null });
    try {
      await client.syncRoster(fromHex(echo.key));
      expect(
        client.peers().find((p) => p.key.every((b, i) => b === fromHex(echo.key)[i]))?.path,
      ).toBe("direct");
    } finally {
      client.close();
    }
    await reopened!.forget();
    expect(await KeptDevice.open(store)).toBeUndefined();
  });

  test("checks the roster it pulls at its own clock", async () => {
    const now = vi.fn(() => Date.now());
    await pairDevice(
      { network, node: fromHex(echo.key), url: echo.url, secret: fromHex(echo.invite) },
      { app: INTEROP_APP, name: "Synthetic clock", store: memoryDeviceStore(), now },
    );
    // Opening the pulled roster and syncing it ask the clock, besides
    // keeping the device.
    expect(now.mock.calls.length).toBeGreaterThan(1);
  });

  test("tells its status, and when it changes", async () => {
    const device = await pairDevice(
      { network, node: fromHex(echo.key), url: echo.url, secret: fromHex(echo.invite) },
      { app: INTEROP_APP, name: "Synthetic watcher", store: memoryDeviceStore() },
    );
    const now = Date.now();
    const status = device.status(now);
    expect(status.standing).toBe("ok");
    expect(status.lapsing).toBe(false);
    const day = 24 * 60 * 60 * 1000;
    expect(status.expiresMs! - now).toBeGreaterThan(20 * day);
    // Past its expiry it has lapsed; with a lapsing bound beyond it, it is
    // lapsing.
    expect(device.status(status.expiresMs! + 10 * 60 * 1000).standing).toBe("expired");
    const seen: boolean[] = [];
    const stop = device.watch((s) => seen.push(s.lapsing), { lapsingMs: 60 * day });
    stop();
    expect(seen).toEqual([true]);
    expect(() => device.watch(() => {}, { everyMs: -1 })).toThrow(RangeError);
  });

  test("pairs through a relay, keeping no direct URL", async () => {
    const store = memoryDeviceStore();
    const device = await pairDevice(
      {
        network,
        node: fromHex(echo.forwardKey),
        relay: { url: echo.tsRelayURL, node: fromHex(echo.forwardNode) },
        secret: fromHex(echo.invite),
      },
      { app: INTEROP_APP, name: "Synthetic relayed browser", store },
    );
    expect(device.standing()).toBe("ok");
    expect(device.url).toBe("");
    expect((await store.load())?.device.url).toBe("");
  });

  test("names a url or a relay, and keeps nothing it did not pair", async () => {
    const store = memoryDeviceStore();
    const opts = { app: INTEROP_APP, name: "Synthetic", store };
    await expect(pairDevice({ network, node: fromHex(echo.key) }, opts)).rejects.toThrow(
      /url or a relay/,
    );
    await expect(
      pairDevice(
        {
          network,
          node: fromHex(echo.key),
          url: echo.url,
          relay: { url: echo.tsRelayURL, node: fromHex(echo.forwardNode) },
        },
        opts,
      ),
    ).rejects.toThrow(/url or a relay/);
    await expect(
      pairDevice(
        { network, node: fromHex(echo.key), url: echo.url, secret: new Uint8Array(32) },
        opts,
      ),
    ).rejects.toThrow();
    expect(await store.load()).toBeUndefined();
  });
});

describe("a device whose keypair the application holds", () => {
  // records is a RecordStore that keeps what it is given.
  function records() {
    const saved: Uint8Array[][] = [];
    let cleared = false;
    return {
      saved,
      cleared: () => cleared,
      store: {
        saveRecords: async (r: Uint8Array[]) => void saved.push(r),
        clear: async () => {
          cleared = true;
        },
      },
    };
  }

  test("stands as its roster says, and hears of each roster change", async () => {
    // A paired device lends its keys and roster: the application might
    // have had them from its Node by any means.
    const paired = await pairDevice(
      { network, node: fromHex(echo.key), url: echo.url, secret: fromHex(echo.invite) },
      { app: INTEROP_APP, name: "Synthetic shell", store: memoryDeviceStore() },
    );
    const kept = records();
    const device = KeptDevice.from(
      paired.keypair,
      { network, node: fromHex(echo.key), url: echo.url },
      paired.roster.records(),
      kept.store,
      Date.now(),
    );
    expect(device.standing()).toBe("ok");
    let changes = 0;
    const errors: unknown[] = [];
    const stopThrowing = device.watchRoster(() => {
      throw new Error("a watcher failed");
    });
    const stop = device.watchRoster(() => changes++);
    const client = device.client({
      app: INTEROP_APP,
      events: null,
      // An onError that throws as well keeps neither the save nor the
      // other watchers from going on.
      onError: (e) => {
        errors.push(e);
        throw new Error("onError failed");
      },
    });
    try {
      await client.syncRoster(fromHex(echo.key));
      // Another device pairing adds its record, which the Node syncs here.
      const other = await pairDevice(
        { network, node: fromHex(echo.key), url: echo.url, secret: fromHex(echo.invite) },
        { app: INTEROP_APP, name: "Synthetic other", store: memoryDeviceStore() },
      );
      const otherKey = other.keypair.publicKey;
      await vi.waitFor(
        () => expect(device.roster.admitted(otherKey, Date.now())?.role).toBe("member"),
        { timeout: 5000 },
      );
      // A watcher that throws keeps none of the others from hearing.
      expect(changes).toBeGreaterThan(0);
      expect(errors.length).toBe(changes);
      stopThrowing();
      await vi.waitFor(() => expect(kept.saved.length).toBeGreaterThan(0));
      const seen = changes;
      stop();
      await device.forget();
      expect(kept.cleared()).toBe(true);
      expect(changes).toBe(seen);
    } finally {
      client.close();
    }
  });

  test("a key the roster lacks is not admitted", async () => {
    const { keypair } = await generateSealedKeypair();
    const device = KeptDevice.from(
      keypair,
      { network, node: fromHex(echo.key), url: "" },
      [],
      records().store,
      Date.now(),
    );
    expect(device.standing()).toBe("expired");
  });

  test("takes only well-formed keys", async () => {
    const { keypair } = await generateSealedKeypair();
    const info = { network, node: fromHex(echo.key), url: "" };
    const store = records().store;
    expect(() =>
      KeptDevice.from(keypair, { ...info, network: new Uint8Array(31) }, [], store, 0),
    ).toThrow(RangeError);
    expect(() =>
      KeptDevice.from(keypair, { ...info, node: new Uint8Array(33) }, [], store, 0),
    ).toThrow(RangeError);
    expect(() =>
      KeptDevice.from({ ...keypair, publicKey: new Uint8Array(31) }, info, [], store, 0),
    ).toThrow(RangeError);
  });

  test("bounds roster watchers with status watchers", async () => {
    const { keypair } = await generateSealedKeypair();
    const device = KeptDevice.from(
      keypair,
      { network, node: fromHex(echo.key), url: "" },
      [],
      records().store,
      Date.now(),
    );
    const stops = [device.watch(() => {})];
    for (let i = 1; i < 64; i++) stops.push(device.watchRoster(() => {}));
    expect(() => device.watchRoster(() => {})).toThrow(RangeError);
    expect(() => device.watch(() => {})).toThrow(RangeError);
    for (const stop of stops) stop();
    expect(device.watchRoster(() => {})).toBeTypeOf("function");
  });
});
