import { describe, expect, inject, test, vi } from "vitest";
import { dial, openServiceStream } from "../conn.ts";
import type { Stream } from "../mux/stream.ts";
import { generateSealedKeypair, openKeypair } from "../noise/sealed.ts";
import { fromHex } from "../noise/testutil.ts";
import { encodeStatement } from "../roster/statement.ts";
import { KeptDevice } from "./device.ts";
import { indexedDBDeviceStore } from "./indexeddb.ts";
import { pairDevice } from "./pair-device.ts";
import { generateSealedSigner, openSigner } from "./sealed-signer.ts";
import { type DeviceStore, memoryDeviceStore } from "./store.ts";

const INTEROP_APP = "interop";
const echo = inject("echo");
const network = fromHex(echo.network);
// STATEMENT_SERVICE is the Go Node's statement check (keywire-peer).
const STATEMENT_SERVICE = 18;

async function readAll(st: Stream): Promise<string> {
  let out = "";
  for (let c = await st.read(); c; c = await st.read()) out += new TextDecoder().decode(c);
  return out;
}

const stores: [string, () => DeviceStore][] = [["memory", memoryDeviceStore]];
if (typeof indexedDB !== "undefined")
  stores.push(["IndexedDB", () => indexedDBDeviceStore(`keywire-test-${Math.random()}`)]);

describe("a sealed signing key", () => {
  test.each(["raw-v1", "wrapped-v1"] as const)("%s opens to the key it sealed", async (kind) => {
    if (kind === "wrapped-v1" && !globalThis.crypto?.subtle) return;
    const { signer, sealed } = await generateSealedSigner(kind);
    expect(sealed.kind).toBe(kind);
    const opened = await openSigner(sealed);
    expect(opened.publicKey).toEqual(signer.publicKey);
    const message = Uint8Array.of(1, 2, 3);
    expect(await opened.sign(message)).toEqual(await signer.sign(message));
    if (kind === "wrapped-v1") expect(sealed.seed.length).not.toBe(32);
    await expect(openSigner({ ...sealed, publicKey: new Uint8Array(32) })).rejects.toThrow(
      /does not match/,
    );
  });
});

describe.runIf(globalThis.crypto?.subtle)("a sealed record of the wrong sizes", () => {
  test("is refused before anything is decrypted or unwrapped", async () => {
    const subtle = globalThis.crypto.subtle;
    const decrypt = vi.spyOn(subtle, "decrypt");
    const unwrap = vi.spyOn(subtle, "unwrapKey");
    try {
      const { sealed } = await generateSealedSigner("wrapped-v1");
      if (sealed.kind !== "wrapped-v1") throw new Error("not wrapped");
      const keys = await generateSealedKeypair();
      if (keys.sealed.kind !== "wrapped-v1") throw new Error("not wrapped");
      decrypt.mockClear();
      unwrap.mockClear();
      for (const bad of [
        { ...sealed, iv: new Uint8Array(11) },
        { ...sealed, seed: new Uint8Array(47) },
        { ...sealed, seed: new Uint8Array(1 << 20) },
        { ...sealed, publicKey: new Uint8Array(31) },
      ])
        await expect(openSigner(bad)).rejects.toThrow(/sealed signing key keywire keeps/);
      for (const bad of [
        { ...keys.sealed, iv: new Uint8Array(13) },
        { ...keys.sealed, privateKey: new Uint8Array(63) },
        { ...keys.sealed, publicKey: new Uint8Array(33) },
      ])
        await expect(openKeypair(bad)).rejects.toThrow(/sealed keypair keywire keeps/);
      expect(decrypt).not.toHaveBeenCalled();
      expect(unwrap).not.toHaveBeenCalled();
      // The well-sized ones still open.
      await openSigner(sealed);
      await openKeypair(keys.sealed);
      expect(decrypt).toHaveBeenCalledTimes(1);
      expect(unwrap).toHaveBeenCalledTimes(1);
    } finally {
      decrypt.mockRestore();
      unwrap.mockRestore();
    }
  });
});

test("a raw record of the wrong sizes is refused, through KeptDevice.of too", async () => {
  const device = {
    sealed: (await generateSealedKeypair()).sealed,
    network: new Uint8Array(32).fill(1),
    node: new Uint8Array(32).fill(2),
    url: "",
  };
  const signer = (await generateSealedSigner("raw-v1")).sealed;
  for (const bad of [
    { ...signer, seed: new Uint8Array(31) },
    { ...signer, seed: new Uint8Array(1 << 20) },
    { ...signer, publicKey: new Uint8Array(33) },
  ]) {
    await expect(openSigner(bad)).rejects.toThrow(/sealed signing key keywire keeps/);
    await expect(
      KeptDevice.of({ ...device, signer: bad }, [], memoryDeviceStore(), Date.now()),
    ).rejects.toThrow(/sealed signing key keywire keeps/);
  }
  const raw = {
    kind: "raw-v1" as const,
    privateKey: new Uint8Array(33),
    publicKey: new Uint8Array(32),
  };
  await expect(openKeypair(raw)).rejects.toThrow(/sealed keypair keywire keeps/);
  await expect(
    KeptDevice.of({ ...device, sealed: raw }, [], memoryDeviceStore(), Date.now()),
  ).rejects.toThrow(/sealed keypair keywire keeps/);
});

describe.each(stores)("%s device store", (_name, make) => {
  test("keeps a device's signing key with it", async () => {
    const store = make();
    const keys = await generateSealedKeypair();
    const signing = await generateSealedSigner(keys.sealed.kind);
    const device = {
      sealed: keys.sealed,
      network: new Uint8Array(32).fill(1),
      node: new Uint8Array(32).fill(2),
      url: "",
      signer: signing.sealed,
    };
    await store.save(device, []);
    const kept = await store.load();
    expect((await openSigner(kept!.device.signer!)).publicKey).toEqual(signing.signer.publicKey);
  });
});

describe("pairDevice with a signing key", () => {
  test("states it, keeps it, and signs statements the Go Node verifies", async () => {
    const store = memoryDeviceStore();
    const device = await pairDevice(
      { network, node: fromHex(echo.key), url: echo.url, secret: fromHex(echo.invite) },
      { app: INTEROP_APP, name: "Synthetic signer", store, signing: true },
    );
    const signer = device.signer();
    expect(signer).toBeDefined();
    const self = device.keypair.publicKey;
    const member = device.roster
      .members(Date.now())
      .find((m) => m.noiseKey.every((b, i) => b === self[i]));
    expect(member?.signingKey).toEqual(signer!.publicKey);
    const reopened = await KeptDevice.open(store);
    expect(reopened?.signer()?.publicKey).toEqual(signer!.publicKey);
    const st = await reopened!.signStatement("interop.check", Uint8Array.of(7));
    expect(device.roster.verifyStatement(st, "interop.check", Date.now()).role).toBe("member");
    const conn = await dial(echo.url, {
      app: INTEROP_APP,
      network,
      keypair: device.keypair,
      remote: fromHex(echo.key),
      credentials: device.roster.credentials(self, Date.now()),
    });
    try {
      const s = openServiceStream(conn, STATEMENT_SERVICE);
      await s.write(encodeStatement(st));
      await s.closeWrite();
      expect(await readAll(s)).toMatch(/^ok 1 /);
    } finally {
      conn.close();
    }
  });

  test("without it, keeps none and signs nothing", async () => {
    const device = await pairDevice(
      { network, node: fromHex(echo.key), url: echo.url, secret: fromHex(echo.invite) },
      { app: INTEROP_APP, name: "Synthetic plain", store: memoryDeviceStore() },
    );
    expect(device.signer()).toBeUndefined();
    expect(() => device.signStatement("interop.check", new Uint8Array())).toThrow(/no signing key/);
    const self = device.keypair.publicKey;
    expect(
      device.roster.members(Date.now()).find((m) => m.noiseKey.every((b, i) => b === self[i]))
        ?.signingKey,
    ).toBeUndefined();
  });
});
