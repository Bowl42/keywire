import { copyBytes } from "../bytes.ts";
import { isSealedKeypair } from "../noise/sealed.ts";
import { validEndpoint } from "../urls.ts";
import { isSealedSigner } from "./sealed-signer.ts";
import type { DeviceStore, StoredDevice } from "./store.ts";

const STORE = "device";
const DEVICE = "self";
const RECORDS = "records";

// indexedDBDeviceStore keeps the device in the browser's IndexedDB, in a
// database of its own named name. The keypair is kept sealed: a WebCrypto
// one cannot be read out, and survives in every browser.
export function indexedDBDeviceStore(name = "keywire-device"): DeviceStore {
  const run = async <T>(
    mode: IDBTransactionMode,
    body: (store: IDBObjectStore) => IDBRequest<T>,
  ): Promise<T> => {
    const db = await open(name);
    try {
      return await new Promise<T>((resolve, reject) => {
        const tx = db.transaction(STORE, mode);
        let req: IDBRequest<T>;
        try {
          req = body(tx.objectStore(STORE));
        } catch (e) {
          tx.abort();
          reject(e);
          return;
        }
        // Resolved only once the transaction commits.
        tx.oncomplete = () => resolve(req.result);
        tx.onabort = () => reject(tx.error ?? new Error("keywire: device storage aborted"));
      });
    } finally {
      db.close();
    }
  };
  return {
    load: async () => {
      let device: IDBRequest | undefined;
      const records = await run("readonly", (s) => {
        device = s.get(DEVICE);
        return s.get(RECORDS);
      });
      return read(device?.result, records);
    },
    save: async (device, records) => {
      await run("readwrite", (s) => {
        s.put(stored(device), DEVICE);
        return s.put(copy(records), RECORDS);
      });
    },
    saveRecords: async (records) => {
      let missing = false;
      try {
        await run("readwrite", (s) => {
          const req = s.count(DEVICE);
          req.onsuccess = () => {
            if (req.result === 0) {
              missing = true;
              s.transaction.abort();
            } else s.put(copy(records), RECORDS);
          };
          return req;
        });
      } catch (e) {
        throw missing ? new Error("keywire: no device is kept") : e;
      }
    },
    clear: async () => {
      await run("readwrite", (s) => s.clear());
    },
  };
}

function open(name: string): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(name, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => {
      req.result.onversionchange = () => req.result.close();
      resolve(req.result);
    };
    req.onerror = () => reject(req.error);
  });
}

function stored(d: StoredDevice): StoredDevice {
  return {
    sealed: d.sealed,
    network: copyBytes(d.network),
    node: copyBytes(d.node),
    url: d.url,
    ...(d.signer && { signer: d.signer }),
  };
}

const copy = (records: Uint8Array[]) => records.map(copyBytes);

// read takes back only what save keeps.
function read(
  device: unknown,
  records: unknown,
): { device: StoredDevice; records: Uint8Array[] } | undefined {
  if (device === undefined && records === undefined) return undefined;
  const d = device as Partial<StoredDevice> | undefined;
  const bytes = (b: unknown, n: number) => b instanceof Uint8Array && b.length === n;
  if (
    !d ||
    !isSealedKeypair(d.sealed) ||
    !bytes(d.network, 32) ||
    !bytes(d.node, 32) ||
    typeof d.url !== "string" ||
    (d.url !== "" && !validEndpoint(d.url)) ||
    (d.signer !== undefined && !isSealedSigner(d.signer)) ||
    !Array.isArray(records) ||
    !records.every((r) => r instanceof Uint8Array)
  )
    throw new Error("keywire: the device kept in IndexedDB is not as keywire keeps it");
  return { device: d as StoredDevice, records };
}
