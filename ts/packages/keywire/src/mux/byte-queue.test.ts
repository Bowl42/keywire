import { expect, test } from "vitest";
import { ByteQueue } from "./byte-queue.ts";

// Bytes come out in the order they went in, across chunk boundaries and
// whatever the sizes of writes and reads, and an emptied queue is empty.
test("byte queue keeps order across chunks", () => {
  const q = new ByteQueue();
  const want: number[] = [];
  const got: number[] = [];
  let next = 0;
  for (let round = 0; round < 200; round++) {
    const size = [1, 100, 16 * 1024 - 1, 16 * 1024, 40_000][round % 5]!;
    const data = new Uint8Array(size).map(() => next++ & 0xff);
    q.write(data);
    want.push(...data);
    for (let take = (round * 7919) % 30_000; q.length > 0 && take > 0; ) {
      const p = q.peek(take);
      expect(p.length).toBeGreaterThan(0);
      got.push(...p);
      q.discard(p.length);
      take -= p.length;
    }
  }
  while (q.length > 0) {
    const p = q.peek(1 << 20);
    got.push(...p);
    q.discard(p.length);
  }
  expect(got).toEqual(want);
  expect(q.peek(10).length).toBe(0);
  q.write(Uint8Array.of(1, 2, 3));
  q.clear();
  expect(q.length).toBe(0);
  expect(q.peek(10).length).toBe(0);
});
