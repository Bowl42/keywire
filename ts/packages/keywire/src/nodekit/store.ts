import { copyBytes } from "../bytes.ts";
import type { Bytes } from "../noise/crypto.ts";
import type { SealedKeypair } from "../noise/sealed.ts";
import type { SealedSigner } from "./sealed-signer.ts";

// StoredDevice is what a DeviceStore keeps of a device besides its roster.
export interface StoredDevice {
  // sealed is the device's keypair as generateSealedKeypair seals it.
  sealed: SealedKeypair;
  // network is the 32-byte NetworkID.
  network: Bytes;
  // node is the static key of the Node the device paired with.
  node: Bytes;
  // url is where the device paired with it directly, or "" if it paired
  // through a relay.
  url: string;
  // signer is the key the device signs statements with, sealed as its
  // keypair is, if it paired with one (PairDeviceOptions.signing).
  signer?: SealedSigner;
}

// RecordStore keeps the roster records of a device whose keypair the
// application holds itself (KeptDevice.from).
export interface RecordStore {
  // saveRecords keeps the records of the device kept.
  saveRecords(records: Uint8Array[]): Promise<void>;
  // clear forgets the device and its records.
  clear(): Promise<void>;
}

// DeviceStore keeps one device and the roster records it holds.
export interface DeviceStore extends RecordStore {
  // load returns what is kept, or undefined if nothing is.
  load(): Promise<{ device: StoredDevice; records: Uint8Array[] } | undefined>;
  // save keeps a device and its records together, in place of any other.
  save(device: StoredDevice, records: Uint8Array[]): Promise<void>;
}

// memoryDeviceStore keeps the device in memory only.
export function memoryDeviceStore(): DeviceStore {
  let kept: { device: StoredDevice; records: Uint8Array[] } | undefined;
  const copy = (records: Uint8Array[]) => records.map(copyBytes);
  return {
    load: async () => kept && { device: { ...kept.device }, records: copy(kept.records) },
    save: async (device, records) => {
      kept = { device: { ...device }, records: copy(records) };
    },
    saveRecords: async (records) => {
      if (!kept) throw new Error("keywire: no device is kept");
      kept.records = copy(records);
    },
    clear: async () => {
      kept = undefined;
    },
  };
}
