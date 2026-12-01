// The rules of shared collections: entries, the order in which writes win,
// the write clock, hashes and buckets, how entries merge, and the index a
// device keeps of each collection (spec/state.md, 2.6 and 5.3). Go:
// internal/stateshared.
import { sha256 } from "@noble/hashes/sha2.js";
import type { SharedLimits } from "./limits.ts";

export const BUCKETS = 16;
// BATCH_ENTRIES bounds the entries of one SyncBatch.
export const BATCH_ENTRIES = 60;
// BATCH_FILL is how many bytes a batch of more than one entry fills up to.
export const BATCH_FILL = 64 << 10;
const MAX_INTEGER = Number.MAX_SAFE_INTEGER;
const MAX_COUNTER = 0xffffffff;

// Entry is one write of one id.
export interface Entry {
  id: string;
  value: Uint8Array;
  deleted: boolean;
  timeMs: number;
  counter: number;
  // writer is the writing device's 32-byte static key.
  writer: Uint8Array;
}

const utf8 = new TextEncoder();

export function utf8Len(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      n += 4;
      i++;
    } else n += 3;
  }
  return n;
}

// validName reports whether name is 1 to max bytes of UTF-8 with no
// control character.
export function validName(name: string, max: number): boolean {
  if (name === "" || name.length > max || !name.isWellFormed() || /\p{Cc}/u.test(name))
    return false;
  return utf8Len(name) <= max;
}

export function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return a.length - b.length;
}

// compareNames orders names by their UTF-8 bytes, as Go orders strings:
// by code point, which UTF-16 order is not past U+D7FF.
export function compareNames(a: string, b: string): number {
  if (a === b) return 0;
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const x = a.charCodeAt(i);
    const y = b.charCodeAt(i);
    if (x === y) continue;
    if (x >= 0xd800 && y >= 0xd800) {
      // Surrogates (a code point past U+FFFF) come after U+E000 to U+FFFF.
      const xs = x <= 0xdfff;
      const ys = y <= 0xdfff;
      if (xs !== ys) return xs ? 1 : -1;
    }
    return x - y;
  }
  return a.length - b.length;
}

export function validEntry(e: Entry, l: Pick<SharedLimits, "maxID" | "maxValue">): boolean {
  return (
    validName(e.id, l.maxID) &&
    e.value.length <= l.maxValue &&
    (!e.deleted || e.value.length === 0) &&
    Number.isSafeInteger(e.timeMs) &&
    e.timeMs > 0 &&
    e.timeMs <= MAX_INTEGER &&
    Number.isInteger(e.counter) &&
    e.counter >= 0 &&
    e.counter <= MAX_COUNTER &&
    e.writer.length === 32 &&
    e.writer.some((b) => b !== 0)
  );
}

// entrySize is what an entry counts against maxBytes.
export const entrySize = (e: Entry) => utf8Len(e.id) + e.value.length;

const sign = (n: number) => (n > 0 ? 1 : n < 0 ? -1 : 0);

// compare orders two writes of an id: the greater wins.
export function compare(a: Entry, b: Entry): number {
  return (
    sign(a.timeMs - b.timeMs) ||
    sign(a.counter - b.counter) ||
    sign(compareBytes(a.writer, b.writer)) ||
    sign(Number(a.deleted) - Number(b.deleted)) ||
    sign(compareBytes(a.value, b.value))
  );
}

const ENTRY = utf8.encode("keywire state entry\0");
const ID = utf8.encode("keywire state id\0");

// hash is an entry's SHA-256 over its canonical layout, in collection.
export function hash(collection: string, e: Entry): Uint8Array {
  const c = utf8.encode(collection);
  const id = utf8.encode(e.id);
  const out = new Uint8Array(
    ENTRY.length + 2 + c.length + 2 + id.length + 1 + 8 + 4 + 32 + 4 + e.value.length,
  );
  const view = new DataView(out.buffer);
  let off = 0;
  out.set(ENTRY, off);
  off += ENTRY.length;
  view.setUint16(off, c.length);
  off += 2;
  out.set(c, off);
  off += c.length;
  view.setUint16(off, id.length);
  off += 2;
  out.set(id, off);
  off += id.length;
  out[off++] = e.deleted ? 1 : 0;
  view.setBigUint64(off, BigInt(e.timeMs));
  off += 8;
  view.setUint32(off, e.counter);
  off += 4;
  out.set(e.writer, off);
  off += 32;
  view.setUint32(off, e.value.length);
  off += 4;
  out.set(e.value, off);
  return sha256(out);
}

// bucket is the bucket id falls into in collection.
export function bucket(collection: string, id: string): number {
  const c = utf8.encode(collection);
  const i = utf8.encode(id);
  const b = new Uint8Array(ID.length + 2 + c.length + i.length);
  b.set(ID);
  new DataView(b.buffer).setUint16(ID.length, c.length);
  b.set(c, ID.length + 2);
  b.set(i, ID.length + 2 + c.length);
  return sha256(b)[0]! >> 4;
}

export type Outcome = "applied" | "lost" | "ahead" | "lapsed" | "full" | "invalid";

export const lapsed = (e: Entry, nowMs: number, l: SharedLimits) =>
  e.deleted && e.timeMs + l.retentionMs < nowMs;

interface Held {
  e: Entry;
  hash: Uint8Array;
  bucket: number;
  // version is the State's sequence number of the entry's last change.
  version: bigint;
}

const EMPTY = sha256(new Uint8Array(0));

// Index is the entries a device holds of one collection, one per id, with
// their hashes and each bucket's digest.
export class Index {
  readonly #entries = new Map<string, Held>();
  #size = 0;
  readonly #digests: Uint8Array[] = Array.from({ length: BUCKETS }, () => EMPTY);
  readonly #dirty: boolean[] = Array.from({ length: BUCKETS }, () => true);

  constructor(readonly collection: string) {}

  get length(): number {
    return this.#entries.size;
  }

  get bytes(): number {
    return this.#size;
  }

  get(id: string): Entry | undefined {
    return this.#entries.get(id)?.e;
  }

  version(id: string): bigint | undefined {
    return this.#entries.get(id)?.version;
  }

  // entries are in order of their ids' bytes.
  entries(): Entry[] {
    return [...this.#entries.values()].map((h) => h.e).sort((a, b) => compareNames(a.id, b.id));
  }

  // set makes e id's entry, as it is: the caller checked it.
  set(e: Entry, version: bigint): void {
    const cur = this.#entries.get(e.id);
    if (cur) this.#size -= entrySize(cur.e);
    const b = cur?.bucket ?? bucket(this.collection, e.id);
    this.#entries.set(e.id, { e, hash: hash(this.collection, e), bucket: b, version });
    this.#size += entrySize(e);
    this.#dirty[b] = true;
  }

  remove(id: string): void {
    const cur = this.#entries.get(id);
    if (!cur) return;
    this.#size -= entrySize(cur.e);
    this.#entries.delete(id);
    this.#dirty[cur.bucket] = true;
  }

  // lapsed are the ids of deletions older than retention at nowMs.
  lapsed(nowMs: number, l: SharedLimits): string[] {
    const out: string[] = [];
    for (const [id, h] of this.#entries) if (lapsed(h.e, nowMs, l)) out.push(id);
    return out.sort(compareNames);
  }

  // digests are each bucket's SHA-256 over the hashes of its entries, in
  // order of their ids' bytes.
  digests(): Uint8Array[] {
    if (this.#dirty.some((d) => d)) {
      const ids: string[][] = Array.from({ length: BUCKETS }, () => []);
      for (const [id, h] of this.#entries) if (this.#dirty[h.bucket]) ids[h.bucket]!.push(id);
      for (let b = 0; b < BUCKETS; b++) {
        if (!this.#dirty[b]) continue;
        const sorted = ids[b]!.sort(compareNames);
        const all = new Uint8Array(sorted.length * 32);
        sorted.forEach((id, i) => {
          all.set(this.#entries.get(id)!.hash, i * 32);
        });
        this.#digests[b] = sorted.length === 0 ? EMPTY : sha256(all);
        this.#dirty[b] = false;
      }
    }
    return [...this.#digests];
  }

  // differing are the entries of the buckets whose digests differ from
  // remote's, in order of their ids' bytes.
  differing(remote: Uint8Array[]): Entry[] {
    const local = this.digests();
    const out: Entry[] = [];
    for (const h of this.#entries.values())
      if (compareBytes(local[h.bucket]!, remote[h.bucket]!) !== 0) out.push(h.e);
    return out.sort((a, b) => compareNames(a.id, b.id));
  }

  // top is the greatest time_ms held and the greatest counter at it.
  top(): { timeMs: number; counter: number } {
    let timeMs = 0;
    let counter = 0;
    for (const { e } of this.#entries.values())
      if (e.timeMs > timeMs || (e.timeMs === timeMs && e.counter > counter)) {
        timeMs = e.timeMs;
        counter = e.counter;
      }
    return { timeMs, counter };
  }

  stage(): Staged {
    return new Staged(this);
  }
}

// Staged is an index with writes not yet committed over it.
export class Staged {
  readonly #over = new Map<string, Entry>();
  #size: number;
  #count: number;

  constructor(readonly index: Index) {
    this.#size = index.bytes;
    this.#count = index.length;
  }

  get(id: string): Entry | undefined {
    return this.#over.get(id) ?? this.index.get(id);
  }

  // changed are the staged entries, in the order they were first staged.
  changed(): Entry[] {
    return [...this.#over.values()];
  }

  // next is the clock of a new write at nowMs: later than every entry
  // held, staged ones included.
  next(nowMs: number): { timeMs: number; counter: number } {
    let { timeMs: topT, counter: topC } = this.index.top();
    for (const e of this.#over.values())
      if (e.timeMs > topT || (e.timeMs === topT && e.counter > topC)) {
        topT = e.timeMs;
        topC = e.counter;
      }
    const timeMs = Math.max(1, nowMs);
    if (topT < timeMs) return { timeMs, counter: 0 };
    if (topC === MAX_COUNTER) return { timeMs: topT + 1, counter: 0 };
    return { timeMs: topT, counter: topC + 1 };
  }

  // merge stages e if it wins over what id holds and fits l. skew applies
  // maxSkewMs, as for entries a peer sends; a device's own writes and kept
  // rows are taken however its clock has moved.
  merge(e: Entry, nowMs: number, l: SharedLimits, skew: boolean): Outcome {
    if (!validEntry(e, l)) return "invalid";
    if (skew && e.timeMs > nowMs + l.maxSkewMs) return "ahead";
    if (lapsed(e, nowMs, l)) return "lapsed";
    const cur = this.get(e.id);
    if (cur && compare(e, cur) <= 0) return "lost";
    const size = this.#size + entrySize(e) - (cur ? entrySize(cur) : 0);
    const count = this.#count + (cur ? 0 : 1);
    if (count > l.maxEntries || size > l.maxBytes) return "full";
    // Staged entries are this device's own copies.
    this.#over.set(e.id, {
      ...e,
      value: new Uint8Array(e.value),
      writer: new Uint8Array(e.writer),
    });
    this.#size = size;
    this.#count = count;
    return "applied";
  }

  // commit applies the staged writes to the index, each at the version
  // version gives it.
  commit(version: () => bigint): void {
    for (const e of this.#over.values()) this.index.set(e, version());
    this.#over.clear();
  }
}
