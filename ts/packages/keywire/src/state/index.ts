// keywire/state: shared collections a Network's devices keep in step, and
// a client of the owned collections, logs, commands, queries, blobs and
// channels its Nodes serve, on one extension service (spec/state.md). Only
// applications that import it carry it.
export {
  Failure,
  Forbidden,
  Indeterminate,
  InvalidExchange,
  NotReady,
  StateFull,
  Stopped,
  TooManyPending,
  Uncertain,
} from "./errors.ts";
export {
  defaultStateLimits,
  MAX_BLOB_CHUNKS,
  MAX_CHUNK_SIZE,
  MIN_CHUNK_SIZE,
  type SharedLimits,
  type StateLimits,
  sharedLimits,
  stateLimits,
} from "./limits.ts";
export {
  type Backoff,
  type BlobRead,
  type BlobStreamSource,
  type Channel,
  type CommandOutcome,
  type FeedBatch,
  type FeedCursor,
  type FeedEntry,
  type FeedHandler,
  type FeedOptions,
  FeedSubscription,
  type GuestOptions,
  type LogHandler,
  type LogOptions,
  type LogRange,
  LogSubscription,
  Mirror,
  type MirrorCopy,
  type NodeInfo,
  newCommandId,
  type OutcomeStatus,
  type PendingCommand,
  type PendingWatcher,
  type ReadBlobOptions,
  Remote,
  type RemoteState,
} from "./remote.ts";
export {
  type CollectionSpec,
  DEFAULT_SERVICE,
  frameBound,
  type Row,
  type RowChanges,
  State,
  type StateOptions,
  type Tx,
  type Unsubscribe,
} from "./state.ts";
export {
  indexedDBStore,
  memoryStore,
  type Stamp,
  type Store,
  type StoreChange,
  type StoredRow,
  storeConformance,
} from "./store.ts";
export { MAX_VARIANT } from "./wire.ts";
