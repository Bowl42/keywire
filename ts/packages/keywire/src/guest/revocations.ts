import { create, toBinary } from "@bufbuild/protobuf";
import { FEATURE_GENESIS_RETIRE, openServiceStream } from "../conn.ts";
import { GuestRevocationsSchema } from "../gen/keywire/v1/guest_pb.ts";
import type { GuestConn } from "../guest-conn.ts";
import { CODE_CANCEL } from "../mux/frame.ts";
import type { Roster } from "../roster/state.ts";

// REVOCATION_SERVICE is the core service on which a Network guest pushes
// its revocation set to the Node it is a guest of (spec/guest.md).
export const REVOCATION_SERVICE = 8;
// maxRevocationFrame bounds one GuestRevocations message; maxRevocationBatch
// the records in it.
export const maxRevocationFrame = 64 * 1024;
export const maxRevocationBatch = 512;
const revocationTimeoutMs = 10_000;
const revocationDebounceMs = 500;

function varintSize(n: number): number {
  let size = 1;
  while (n >= 0x80) {
    n = Math.floor(n / 0x80);
    size++;
  }
  return size;
}

// revocationBatches splits a revocation set, in its order, into batches of
// at most 512 records and 65536 encoded bytes (Go: revocationBatches).
export function revocationBatches(records: Uint8Array[]): Uint8Array[][] {
  const batches: Uint8Array[][] = [];
  let batch: Uint8Array[] = [];
  let size = 0;
  for (const r of records) {
    const n = 1 + varintSize(r.length) + r.length;
    if (batch.length === maxRevocationBatch || size + n > maxRevocationFrame) {
      batches.push(batch);
      batch = [];
      size = 0;
    }
    batch.push(r);
    size += n;
  }
  if (batch.length) batches.push(batch);
  return batches;
}

// encodeRevocations is one batch's GuestRevocations message.
export function encodeRevocations(batch: Uint8Array[]): Uint8Array<ArrayBuffer> {
  return toBinary(GuestRevocationsSchema, create(GuestRevocationsSchema, { records: batch }));
}

function frame(body: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(4 + body.length);
  new DataView(out.buffer).setUint32(0, body.length);
  out.set(body, 4);
  return out;
}

function sameSet(a: Uint8Array[], b: Uint8Array[]): boolean {
  return (
    a.length === b.length &&
    a.every((x, i) => x.length === b[i]!.length && x.every((v, j) => v === b[i]![j]))
  );
}

// pushRevocations writes set in batches and waits, at most 10 s, for the
// Node to take them all: it closes its side, or resets the stream. It
// never throws: a push that fails is dropped.
async function pushRevocations(conn: GuestConn, set: Uint8Array[]): Promise<void> {
  if (!set.length) return;
  let st: ReturnType<typeof openServiceStream>;
  try {
    st = openServiceStream(conn, REVOCATION_SERVICE);
  } catch {
    return;
  }
  const timer = setTimeout(() => st.reset(CODE_CANCEL), revocationTimeoutMs);
  try {
    for (const batch of revocationBatches(set)) await st.write(frame(encodeRevocations(batch)));
    await st.closeWrite();
    // The Node sends nothing.
    if ((await st.read()) !== null) st.reset(CODE_CANCEL);
  } catch {
    st.reset(CODE_CANCEL);
  } finally {
    clearTimeout(timer);
  }
}

// RevocationPush is a guest connection's pushing of its roster's
// revocation set: changed is what the roster's watch calls; pending counts
// the work queued, the push running and at most one more, whatever the
// number of changes meanwhile.
export interface RevocationPush {
  changed(): void;
  pending(): number;
}

// startRevocationPush pushes roster's revocation set on conn once; then,
// debounceMs after the last call of changed, the set is pushed again if it
// differs from the one last pushed, until conn closes. One worker pushes,
// one push at a time; changes while it pushes set a single flag, so the
// work queued stays bounded however often the roster changes. A push that
// fails is not tried again until the set changes. stop, called once conn
// closes, ends the watch.
export function startRevocationPush(
  conn: GuestConn,
  roster: Roster,
  stop: () => void,
  debounceMs = revocationDebounceMs,
): RevocationPush {
  // A Node that does not state it reads genesis-retires refuses the whole
  // set for one record it cannot read: it is sent the set without them.
  const retires = (conn.features & FEATURE_GENESIS_RETIRE) !== 0n;
  let last = roster.revocations(retires);
  let timer: ReturnType<typeof setTimeout> | undefined;
  let closed = false;
  let dirty = false;
  let working = true;
  const work = async () => {
    working = true;
    try {
      while (dirty && !closed) {
        dirty = false;
        const set = roster.revocations(retires);
        if (sameSet(set, last)) continue;
        last = set;
        await pushRevocations(conn, set);
      }
    } finally {
      working = false;
    }
  };
  void pushRevocations(conn, last).then(work);
  void conn.closed.then(() => {
    closed = true;
    clearTimeout(timer);
    stop();
  });
  return {
    changed() {
      if (closed) return;
      clearTimeout(timer);
      timer = setTimeout(() => {
        dirty = true;
        if (!working) void work();
      }, debounceMs);
    },
    pending: () => (working ? 1 : 0) + (dirty ? 1 : 0),
  };
}
