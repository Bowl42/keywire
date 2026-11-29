import { hexToBytes as h } from "@noble/hashes/utils.js";
import { expect, test, vi } from "vitest";
import vectors from "../../../../../testdata/vectors/roster/merge.json";
import { maxBatch } from "../roster/limits.ts";
import { Roster } from "../roster/state.ts";
import { applyRecords } from "./apply.ts";

test("retries once in received order and leaves remaining dependencies for the next exchange", () => {
  const scenario = vectors.scenarios.find((s) => s.name === "three-deep-owner-chain")!;
  const [root, ownerB, ownerC, ownerD, member] = scenario.steps[0]!.apply.map(h);
  const network = h(vectors.network_id);
  const now = scenario.steps[0]!.now;
  const source = Roster.open(network, [root!, ownerB!, ownerC!, ownerD!, member!], now);
  const target = Roster.open(network, [], now);
  const apply = vi.spyOn(target, "apply");
  const records = [
    ...Array.from({ length: maxBatch }, () => member!),
    ...Array.from({ length: maxBatch }, () => ownerD!),
    root!,
    ownerB!,
    ownerC!,
  ];
  expect(applyRecords(target, records, now)).toBe(true);
  expect(apply.mock.calls.map(([batch]) => batch.length)).toEqual([
    maxBatch,
    maxBatch,
    3,
    maxBatch,
    maxBatch,
  ]);
  expect(target.owners()).toHaveLength(4);
  expect(target.members(now)).toEqual([]);
  expect(applyRecords(target, records, now)).toBe(true);
  expect(target.records()).toEqual(source.records());
  expect(applyRecords(target, records, now)).toBe(false);
});
