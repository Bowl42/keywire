import { create } from "@bufbuild/protobuf";
import { afterEach, expect, test, vi } from "vitest";
import { RosterRecordsSchema, RosterSummarySchema } from "../gen/keywire/v1/sync_pb.ts";
import type { Session } from "../mux/session.ts";
import { testPair } from "../mux/test-pair.ts";
import { frameLimit, RosterFrames, recordLimit } from "./frame.ts";
import { readRecords, readSummary, writeRecords } from "./records.ts";

const opened: Session[] = [];
afterEach(() => {
  for (const session of opened.splice(0)) session.close();
});

async function frames() {
  const [a, b] = testPair();
  opened.push(a, b);
  const stream = a.openStream();
  const peer = await b.acceptStream();
  return { stream, peer, writer: new RosterFrames(stream), reader: new RosterFrames(peer) };
}

test("rejects an oversized length before reading or allocating its body", async () => {
  const { stream, peer, reader } = await frames();
  const read = vi.spyOn(peer, "read");
  await stream.write(Uint8Array.of(255, 255, 255, 255));
  await expect(reader.read(RosterSummarySchema)).rejects.toThrow(/exceeds limit/);
  expect(read).toHaveBeenCalledTimes(1);
});

test("reads fragmented and consecutive protobuf frames, including an empty frame", async () => {
  const { stream, reader } = await frames();
  await stream.write(Uint8Array.of(0));
  await stream.write(Uint8Array.of(0, 0, 0, 0, 0));
  await stream.write(Uint8Array.of(0, 2, 16, 1));
  expect(await reader.read(RosterRecordsSchema)).toEqual(create(RosterRecordsSchema));
  expect((await reader.read(RosterRecordsSchema)).more).toBe(true);
});

test.each([0, 1, 61, recordLimit])("batches %i records within the frame limit", async (count) => {
  const { stream, writer, reader } = await frames();
  const records = Array.from({ length: count }, () => new Uint8Array(1024).fill(42));
  const sent = writeRecords(writer, records).then(() => stream.closeWrite());
  expect(await readRecords(reader)).toEqual(records);
  await sent;
  await reader.end();
});

test("shrinks batches to fit the encoded byte limit", async () => {
  const { writer, reader } = await frames();
  const records = Array.from({ length: 60 }, () => new Uint8Array(2000));
  const sent = writeRecords(writer, records);
  const first = await reader.read(RosterRecordsSchema);
  expect(first.records.length).toBeLessThan(60);
  expect(first.more).toBe(true);
  const rest = await readRecords(reader);
  expect(first.records.length + rest.length).toBe(60);
  await sent;
});

test("rejects more than 32 summary signers", async () => {
  const { writer, reader } = await frames();
  await writer.write(
    RosterSummarySchema,
    create(RosterSummarySchema, {
      signers: Array.from({ length: 33 }, () => ({})),
    }),
  );
  await expect(readSummary(reader)).rejects.toThrow(/too many roster signers/);
});

test("rejects records beyond the cumulative exchange limit", async () => {
  const { writer, reader } = await frames();
  const sent = (async () => {
    for (let i = 0; i < 35; i++) {
      await writer.write(
        RosterRecordsSchema,
        create(RosterRecordsSchema, {
          records: Array.from({ length: 60 }, () => Uint8Array.of(42)),
          more: true,
        }),
      );
    }
  })();
  await expect(readRecords(reader)).rejects.toThrow(/invalid roster records/);
  await sent;
});

test("rejects oversized sends and truncated input", async () => {
  const { stream, writer, reader } = await frames();
  await expect(
    writeRecords(
      writer,
      Array.from({ length: recordLimit + 1 }, () => new Uint8Array(0)),
    ),
  ).rejects.toThrow(/too many roster records/);
  await expect(writeRecords(writer, [new Uint8Array(frameLimit)])).rejects.toThrow(
    /exceeds frame limit/,
  );
  await stream.write(Uint8Array.of(0, 0));
  await stream.closeWrite();
  await expect(reader.read(RosterSummarySchema)).rejects.toThrow(/truncated/);
});

test("refuses a batch beyond 60 records or an empty one that says more follow", async () => {
  for (const batch of [
    { records: Array.from({ length: 61 }, () => Uint8Array.of(42)), more: false },
    { records: [], more: true },
  ]) {
    const { writer, reader } = await frames();
    await writer.write(RosterRecordsSchema, create(RosterRecordsSchema, batch));
    await expect(readRecords(reader)).rejects.toThrow(/invalid roster records/);
  }
});

test("refuses service digests that are not whole, or all zero", async () => {
  const digests = (length: number, fill: number) => new Uint8Array(length).fill(fill);
  for (const serviceDigests of [digests(2047, 1), digests(2049, 1), digests(2048, 0)]) {
    const { writer, reader } = await frames();
    await writer.write(RosterSummarySchema, create(RosterSummarySchema, { serviceDigests }));
    await expect(readSummary(reader)).rejects.toThrow(/invalid roster summary/);
  }
  const { writer, reader } = await frames();
  const serviceDigests = digests(2048, 1);
  await writer.write(RosterSummarySchema, create(RosterSummarySchema, { serviceDigests }));
  expect((await readSummary(reader)).serviceDigests).toEqual(serviceDigests);
});

test("refuses a summary unless it has one well-formed digest a signer, in order", async () => {
  const digest = (signer: number, maxSeq = 1n) => ({
    signer: new Uint8Array(32).fill(signer),
    maxSeq,
    digest: new Uint8Array(32),
  });
  const cases = [
    [{ ...digest(1), signer: new Uint8Array(31) }],
    [{ ...digest(1), digest: new Uint8Array(31) }],
    [digest(1, 0n)],
    [digest(1), digest(1)],
    [digest(2), digest(1)],
  ];
  for (const signers of cases) {
    const { writer, reader } = await frames();
    await writer.write(RosterSummarySchema, create(RosterSummarySchema, { signers }));
    await expect(readSummary(reader)).rejects.toThrow(/invalid roster summary/);
  }
  const { writer, reader } = await frames();
  await writer.write(
    RosterSummarySchema,
    create(RosterSummarySchema, { signers: [digest(1), digest(2)] }),
  );
  expect((await readSummary(reader)).signers).toHaveLength(2);
});
