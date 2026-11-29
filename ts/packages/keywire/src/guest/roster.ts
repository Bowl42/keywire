import { maxCredentials, maxEnvelopeSize } from "../roster/limits.ts";
import { Roster } from "../roster/state.ts";

export function freshRoster(
  network: Uint8Array,
  records: Uint8Array[],
  nowMs: number,
  domain?: string,
): Roster {
  if (
    !records.length ||
    records.length > maxCredentials ||
    records.some((r) => r.length > maxEnvelopeSize)
  )
    throw new Error("keywire: invalid guest credentials");
  const roster = Roster.open(network, [], nowMs, domain);
  const result = roster.apply(records, nowMs);
  if (result.error || result.results.some((r) => !r.accepted))
    throw new Error("keywire: invalid guest credentials");
  return roster;
}
