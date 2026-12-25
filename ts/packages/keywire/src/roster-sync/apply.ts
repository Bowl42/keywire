import { maxBatch } from "../roster/limits.ts";
import { mergeOrder } from "../roster/merge.ts";
import type { Roster } from "../roster/state.ts";

// applyRecords merges the records of one transfer, at most as many as a
// roster holds, together: an owner's removal comes with a copy of each grant
// it carries over, and the copies may fit only as the removal drops the
// grants themselves. If they pass a limit so, it takes those chunks that fit,
// each part of mergeOrder apart.
export function applyRecords(roster: Roster, records: Uint8Array[], now: number): boolean {
  const whole = roster.applyWhole(records, now);
  if (!whole.error) return whole.changed;
  const apply = (records: Uint8Array[]) => {
    const rejected: Uint8Array[] = [];
    for (let start = 0; start < records.length; start += maxBatch) {
      const batch = records.slice(start, start + maxBatch);
      // Capacity failures also appear in results; retry them with other rejections.
      for (const [i, input] of roster.apply(batch, now).results.entries()) {
        if (!input.accepted) rejected.push(batch[i]!);
      }
    }
    return rejected;
  };
  return roster.together(() => {
    // Earlier chunks may precede their signer's owner-add in a later chunk,
    // and lack the room an owner-remove makes.
    const rejected = mergeOrder(records).map(apply);
    rejected.map(apply);
  });
}
