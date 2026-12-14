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
  includeV2 = true,
): Promise<void> {
  const frames = new RosterFrames(stream);
  const receive = async () => {
    const records = await readRecords(frames);
    if (applyRecords(roster, records, now())) onChange(roster.records());
  };
  if (opener) {
    await frames.write(RosterSummarySchema, summary(roster, includeV2));
    await receive();
  }
  const remote = await readSummary(frames);
  await writeRecords(frames, differingRecords(roster, remote, includeV2));
  if (!opener) {
    await frames.write(RosterSummarySchema, summary(roster, includeV2));
    await receive();
  }
  await stream.closeWrite();
  await frames.end();
}
