// keywire/nodekit: what a device needs around its connections besides the
// transport: pairing with a Node, keeping what it paired as, running a
// Client as that device, and hearing of its standing.
export {
  type DeviceInfo,
  type KeptClientOptions,
  KeptDevice,
  type Standing,
  type Status,
  type WatchOptions,
} from "./device.ts";
export { indexedDBDeviceStore } from "./indexeddb.ts";
export { type PairDeviceOptions, type PairTarget, pairDevice } from "./pair-device.ts";
export type { SealedSigner, WrappedSigner } from "./sealed-signer.ts";
export {
  type DeviceStore,
  memoryDeviceStore,
  type RecordStore,
  type StoredDevice,
} from "./store.ts";
