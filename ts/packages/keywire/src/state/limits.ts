// The limits of keywire/state and the frame bound they derive
// (spec/state.md, sections 5.4 and 7), as Go's state.Limits.

const KIB = 1 << 10;
const MIB = 1 << 20;
const GIB = 1 << 30;
const DAY = 24 * 60 * 60 * 1000;

// MAX_BLOB_CHUNKS bounds the chunks of one blob, so a hash list is at most
// 2 MiB; MIN_CHUNK_SIZE and MAX_CHUNK_SIZE bound limits.chunkSize.
export const MAX_BLOB_CHUNKS = 65536;
// MAX_TRAILER bounds a request's trailer: the fields of its body past its
// payload (spec/state.md, 5.1).
export const MAX_TRAILER = 1024;
export const MIN_CHUNK_SIZE = 64 * KIB;
export const MAX_CHUNK_SIZE = 16 * MIB;

// StateLimits bound a State and what its Remotes take. Every device of a
// Network should use the same as its Nodes: a frame past this device's
// bound is refused on its length alone.
export interface StateLimits {
  maxName: number;
  maxValue: number;
  maxPayload: number;
  pageEntries: number;
  pageBytes: number;
  maxQueryArgs: number;
  maxQueryResult: number;
  maxChannelMessage: number;
  // maxCommandResult bounds a command's result this device takes: at most
  // 16 MiB and the frame bound the other limits derive with no shared
  // collection less 128, so a result and its read-back fit a frame.
  // Absent, it is 512 KiB, or that bound if less (spec/state.md, 7).
  maxCommandResult: number;
  // chunkSize cuts blobs into chunks, each hashed and verified on its own:
  // a power of two from 64 KiB to 16 MiB, alike on every device
  // (spec/state.md, 2.9). maxBlob bounds one blob, at most
  // MAX_BLOB_CHUNKS chunks.
  chunkSize: number;
  maxBlob: number;
  maxCollections: number;
  syncsPerConn: number;
  txRows: number;
  txBytes: number;
}

// SharedLimits bound one shared collection.
export interface SharedLimits {
  maxID: number;
  maxValue: number;
  maxEntries: number;
  maxBytes: number;
  retentionMs: number;
  maxSkewMs: number;
}

export const defaultStateLimits: Readonly<StateLimits> = Object.freeze({
  maxName: 256,
  maxValue: 512 * KIB,
  maxPayload: 512 * KIB,
  pageEntries: 1024,
  pageBytes: 256 * KIB,
  maxQueryArgs: 64 * KIB,
  maxQueryResult: 512 * KIB,
  maxChannelMessage: 512 * KIB,
  maxCommandResult: 512 * KIB,
  chunkSize: MIB,
  maxBlob: 4 * GIB,
  maxCollections: 64,
  syncsPerConn: 2,
  txRows: 4096,
  txBytes: 64 * MIB,
});

// COMMAND_RESULT_ROOM is what a frame holds beside a command's result: an
// OutcomeResult's epoch, digest and framing take under 100 bytes.
const COMMAND_RESULT_ROOM = 128;

// maxCommandResult is derived from the other limits (stateLimits).
const stateBounds: Record<Exclude<keyof StateLimits, "maxCommandResult">, [number, number]> = {
  maxName: [1, 0xffff],
  maxValue: [1, 16 * MIB],
  maxPayload: [1, 16 * MIB],
  pageEntries: [1, 65536],
  pageBytes: [KIB, 16 * MIB],
  maxQueryArgs: [1, 16 * MIB],
  maxQueryResult: [1, 16 * MIB],
  maxChannelMessage: [1, 16 * MIB],
  chunkSize: [MIN_CHUNK_SIZE, MAX_CHUNK_SIZE],
  maxBlob: [1, MAX_BLOB_CHUNKS * MAX_CHUNK_SIZE],
  maxCollections: [1, 1024],
  syncsPerConn: [1, 16],
  txRows: [1, 1 << 20],
  txBytes: [KIB, GIB],
};

// bounded is v, or d if v is absent; anything but a safe integer from lo to
// hi is refused. 0 is a value, checked as any other.
export function bounded(
  v: number | undefined,
  d: number,
  lo: number,
  hi: number,
  name: string,
): number {
  if (v === undefined) return d;
  if (!Number.isSafeInteger(v) || v < lo || v > hi)
    throw new RangeError(`keywire: state ${name} must be an integer from ${lo} to ${hi}`);
  return v;
}

// stateLimits are given with every absent field at its default, or a
// RangeError if a field is outside its bound.
export function stateLimits(given: Partial<StateLimits> = {}): StateLimits {
  const l = { ...defaultStateLimits };
  for (const key of Object.keys(stateBounds) as (keyof typeof stateBounds)[]) {
    const [lo, hi] = stateBounds[key];
    l[key] = bounded(given[key], defaultStateLimits[key], lo, hi, `limits.${key}`);
  }
  if ((l.chunkSize & (l.chunkSize - 1)) !== 0)
    throw new RangeError("keywire: state limits.chunkSize must be a power of two");
  if (given.maxBlob === undefined) l.maxBlob = Math.min(l.maxBlob, MAX_BLOB_CHUNKS * l.chunkSize);
  if (l.maxBlob > MAX_BLOB_CHUNKS * l.chunkSize)
    throw new RangeError(
      `keywire: state limits.maxBlob must be 1 to ${MAX_BLOB_CHUNKS * l.chunkSize} (MAX_BLOB_CHUNKS × chunkSize)`,
    );
  const most = frameBoundOf(l, []) - COMMAND_RESULT_ROOM;
  l.maxCommandResult = bounded(
    given.maxCommandResult,
    Math.min(defaultStateLimits.maxCommandResult, most),
    1,
    Math.min(most, 16 * MIB),
    "limits.maxCommandResult",
  );
  return l;
}

// sharedLimits are given with every absent field at its default, checked
// against the State's limits l.
export function sharedLimits(given: Partial<SharedLimits> = {}, l: StateLimits): SharedLimits {
  const maxID = bounded(given.maxID, Math.min(128, l.maxName), 1, l.maxName, "shared maxID");
  const maxValue = bounded(
    given.maxValue,
    Math.min(16 * KIB, l.maxValue),
    1,
    l.maxValue,
    "shared maxValue",
  );
  const maxEntries = bounded(given.maxEntries, 1024, 1, 1 << 20, "shared maxEntries");
  const maxBytes = bounded(
    given.maxBytes,
    Math.max(MIB, maxValue),
    maxValue,
    GIB,
    "shared maxBytes",
  );
  const retentionMs = bounded(given.retentionMs, 30 * DAY, 1, 3653 * DAY, "shared retentionMs");
  const maxSkewMs = bounded(
    given.maxSkewMs,
    Math.min(60 * 60 * 1000, retentionMs),
    1,
    retentionMs,
    "shared maxSkewMs",
  );
  return { maxID, maxValue, maxEntries, maxBytes, retentionMs, maxSkewMs };
}

// MAX_FRAME bounds every frame: a 4-byte length carries more, but both
// runtimes index buffers with 31 bits.
export const MAX_FRAME = 0x7fffffff;

// varintLen is how many bytes n takes as a protobuf varint.
export function varintLen(n: number): number {
  let l = 1;
  for (; n >= 0x80; n = Math.floor(n / 128)) l++;
  return l;
}

// frameBound is the largest message a State under l whose shared
// collections have the limits shared sends or takes (spec/state.md, 5.4).
// Every input is bounded, so the arithmetic stays exact below 2^53; a bound
// past MAX_FRAME throws RangeError.
export function frameBoundOf(l: StateLimits, shared: readonly SharedLimits[]): number {
  const f = (n: number) => 2 + varintLen(n) + n;
  const u = 12;
  const env = (n: number) => u + f(n);
  const name = f(l.maxName);
  const ro = 2 * u + 3 * (2 + varintLen(l.maxName + l.maxValue + 64));
  const rows = env(
    4 * u + f(f(16) + u) + l.pageEntries * ro + Math.max(l.pageBytes, l.maxName + l.maxValue),
  );
  const logs = env(
    2 * u + f(16) + l.pageEntries * (2 + varintLen(l.maxValue)) + Math.max(l.pageBytes, l.maxValue),
  );
  // A feed batch: its entries' overhead is under a row's, so it never
  // raises the bound past rows (spec/state.md, 5.4).
  const fe = 2 * u + 2 * (2 + varintLen(l.maxValue + 2 * u + 12));
  const feeds = env(4 * u + f(16) + l.pageEntries * fe + Math.max(l.pageBytes, l.maxValue));
  const request = env(64 + name + f(Math.max(l.maxPayload, l.maxQueryArgs)) + MAX_TRAILER);
  const answer = env(u + f(Math.max(l.maxQueryResult, l.maxChannelMessage, l.pageBytes)));
  let sync = 0;
  for (const s of shared) {
    const entry = f(s.maxID) + f(s.maxValue) + 3 * u + f(32);
    sync = Math.max(sync, env(Math.max(65536, name + f(entry))));
  }
  const summary = env(l.maxCollections * f(name + 16 * f(32)));
  const bound = Math.max(65536, rows, logs, feeds, request, answer, sync, summary);
  if (!Number.isSafeInteger(bound) || bound > MAX_FRAME)
    throw new RangeError("keywire: the state limits derive a frame bound past 2^31-1 bytes");
  return bound;
}
