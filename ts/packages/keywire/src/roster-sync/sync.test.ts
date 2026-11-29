import { hexToBytes as h } from "@noble/hashes/utils.js";
import { afterEach, expect, test, vi } from "vitest";
import vectors from "../../../../../testdata/vectors/roster/envelopes.json";
import mergeVectors from "../../../../../testdata/vectors/roster/merge.json";
import { type Conn, openServiceStream, registerService } from "../conn.ts";
import { RosterRecordsSchema, RosterSummarySchema } from "../gen/keywire/v1/sync_pb.ts";
import type { Stream } from "../mux/stream.ts";
import { maxBatch } from "../roster/limits.ts";
import { Roster } from "../roster/state.ts";
import { RosterFrames } from "./frame.ts";
import { syncRoster } from "./sync.ts";
import { connectionPair } from "./test-pair.ts";

const network = h(vectors.network_id);
const now = vectors.now;
const vector = (name: string) => h(vectors.cases.find((c) => c.name === name)!.envelope);
const genesis = vector("valid-owner_add");
const opened: Conn[] = [];
afterEach(() => {
  for (const conn of opened.splice(0)) conn.close();
  vi.useRealTimers();
});

async function pair() {
  const both = await connectionPair();
  opened.push(...both);
  return both;
}

test("exchanges between TS rosters, coalesces calls, and persists only changes", async () => {
  const [a, b] = await pair();
  const ra = Roster.open(network, [genesis, vector("valid-member")], now);
  const rb = Roster.open(network, [genesis, vector("valid-node")], now);
  const saveA = vi.fn();
  const saveB = vi.fn();
  const sa = syncRoster(a, ra, saveA, { now: () => now });
  const sb = syncRoster(b, rb, saveB, { now: () => now });
  const pending = Array.from({ length: 10 }, () => sa.sync());
  expect(pending.every((p) => p === pending[0])).toBe(true);
  await Promise.all([...pending, sb.sync()]);
  expect(ra.records()).toEqual(rb.records());
  expect(ra.records()).toHaveLength(3);
  expect(saveA).toHaveBeenCalledOnce();
  expect(saveB).toHaveBeenCalledOnce();
  expect(saveA).toHaveBeenCalledWith(ra.records());
  await sa.sync();
  expect(saveA).toHaveBeenCalledOnce();
  sa.close();
  sb.close();
  await expect(sa.sync()).rejects.toThrow(/closed/);
});

test("retries members whose signer arrives in a later chunk and persists once", async () => {
  const [a, b] = await pair();
  const scenario = mergeVectors.scenarios.find((s) => s.name === "record-before-signer-owner-add")!;
  const [root, member, owner] = scenario.steps[0]!.apply.map(h);
  const source = Roster.open(network, [root!, member!, owner!], now);
  const records = [
    ...Array.from({ length: 2 * maxBatch }, () => member!),
    root!,
    owner!,
    Uint8Array.of(42),
  ];
  const target = Roster.open(network, [], now);
  const apply = vi.spyOn(target, "apply");
  const saved = vi.fn();
  registerService(b, 1, (stream) => {
    void (async () => {
      const frames = new RosterFrames(stream);
      await frames.read(RosterSummarySchema);
      for (const [i, record] of records.entries()) {
        await frames.write(RosterRecordsSchema, {
          $typeName: "keywire.v1.RosterRecords",
          records: [record],
          more: i < records.length - 1,
        });
      }
      await frames.write(RosterSummarySchema, {
        $typeName: "keywire.v1.RosterSummary",
        signers: [],
      });
      await frames.read(RosterRecordsSchema);
      await stream.closeWrite();
    })();
  });
  const handle = syncRoster(a, target, saved, { now: () => now });
  await handle.sync();
  expect(target.records()).toEqual(source.records());
  expect(apply.mock.calls.slice(0, 6).map(([batch]) => batch.length)).toEqual([
    maxBatch,
    maxBatch,
    3,
    maxBatch,
    maxBatch,
    1,
  ]);
  for (const i of [0, 1]) {
    expect(
      apply.mock.results[i]!.value.results.every((r: { code: string }) => r.code === "not_owner"),
    ).toBe(true);
  }
  expect(saved).toHaveBeenCalledOnce();
  expect(saved).toHaveBeenCalledWith(source.records());
  handle.close();
});

test("resets a stalled exchange and releases its slot", async () => {
  const [a, b] = await pair();
  registerService(b, 1, () => {});
  const handle = syncRoster(a, Roster.open(network, [], now), () => {}, { timeoutMs: 20 });
  await expect(handle.sync()).rejects.toThrow(/reset/);
  await expect(handle.sync()).rejects.toThrow(/reset/);
  handle.close();
});

test("resets a third incoming exchange while two are stalled", async () => {
  const [a, b] = await pair();
  const incoming = vi.fn((stream: Stream) => stream.reset(1));
  registerService(a, 1, incoming);
  const handle = syncRoster(b, Roster.open(network, [], now), () => {});
  await handle.sync().catch(() => {});
  const first = openServiceStream(a, 1);
  const second = openServiceStream(a, 1);
  const third = openServiceStream(a, 1);
  await expect(third.read()).rejects.toMatchObject({ remote: true });
  const waiting = handle.sync();
  expect(incoming).toHaveBeenCalledOnce();
  first.reset(1);
  await expect(waiting).rejects.toThrow(/reset/);
  expect(incoming).toHaveBeenCalledTimes(2);
  handle.close();
  await expect(second.read()).rejects.toMatchObject({ remote: true });
});

test("resets malformed incoming exchanges without changing the roster", async () => {
  const [a, b] = await pair();
  registerService(a, 1, (stream) => stream.reset(1));
  const roster = Roster.open(network, [genesis], now);
  const saved = vi.fn();
  const handle = syncRoster(b, roster, saved);
  await handle.sync().catch(() => {});
  const stream = openServiceStream(a, 1);
  await stream.write(Uint8Array.of(255, 255, 255, 255));
  await expect(stream.read()).rejects.toMatchObject({ remote: true });
  expect(roster.records()).toEqual([genesis]);
  expect(saved).not.toHaveBeenCalled();
  handle.close();
});
