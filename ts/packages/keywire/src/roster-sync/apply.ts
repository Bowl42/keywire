import { maxBatch } from "../roster/limits.ts";
import type { Roster } from "../roster/state.ts";

// applyRecords merges the records of one transfer, at most as many as a
// roster holds, together: an owner's removal comes with a copy of each grant
// it carries over, and the copies may fit only as the removal drops the
// grants themselves. If they pass a limit so, it takes those chunks that fit.
export function applyRecords(roster: Roster, records: Uint8Array[], now: number): boolean {
  const whole = roster.applyWhole(records, now);
  if (!whole.error) return whole.changed;
  let changed = false;
  const apply = (records: Uint8Array[]) => {
    const rejected: Uint8Array[] = [];
    for (let start = 0; start < records.length; start += maxBatch) {
      const batch = records.slice(start, start + maxBatch);
      // Capacity failures also appear in results; retry them with other rejections.
      const result = roster.apply(batch, now);
      changed ||= result.changed;
      for (const [i, input] of result.results.entries()) {
        if (!input.accepted) rejected.push(batch[i]!);
      }
    }
    return rejected;
  };
  // Earlier chunks may precede their signer's owner-add in a later chunk.
  const rejected = apply(records);
  apply(rejected);
  return changed;
}
