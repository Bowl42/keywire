import { RosterSummarySchema } from "../gen/keywire/v1/sync_pb.ts";
import type { Stream } from "../mux/stream.ts";
import type { Roster } from "../roster/state.ts";
import { applyRecords } from "./apply.ts";
import { RosterFrames } from "./frame.ts";
import { differingRecords, readRecords, readSummary, summary, writeRecords } from "./records.ts";

export async function exchange(
  stream: Stream,
  roster: Roster,
  opener: boolean,
  onChange: (records: Uint8Array[]) => void,
  now: () => number,
  // services says the connection has FEATURE_NAMED_SERVICES: summaries carry
  // the digests of the records services sign. Without it neither side sends
  // those records or takes the digests.
  services = false,
): Promise<void> {
  const frames = new RosterFrames(stream);
  const receive = async () => {
    const records = await readRecords(frames);
    if (applyRecords(roster, records, now())) onChange(roster.records());
  };
  if (opener) {
    await frames.write(RosterSummarySchema, summary(roster, services));
    await receive();
  }
  const remote = await readSummary(frames);
  if (remote.serviceDigests.length !== 0 && !services)
    throw new Error("keywire: service digests on a connection without named services");
  await writeRecords(frames, differingRecords(roster, remote, services));
  if (!opener) {
    await frames.write(RosterSummarySchema, summary(roster, services));
    await receive();
  }
  await stream.closeWrite();
  await frames.end();
}
