import { maxBatch } from "../roster/limits.ts";
import type { Roster } from "../roster/state.ts";

export function applyRecords(roster: Roster, records: Uint8Array[], now: number): boolean {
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
