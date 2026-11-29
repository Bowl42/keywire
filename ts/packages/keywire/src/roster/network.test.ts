import { create, type MessageInitShape, toBinary } from "@bufbuild/protobuf";
import { ed25519 } from "@noble/curves/ed25519.js";
import { concatBytes, hexToBytes as h } from "@noble/hashes/utils.js";
import { expect, test, vi } from "vitest";
import vectors from "../../../../../testdata/vectors/roster/envelopes.json";
import { RecordKind, RecordPayloadSchema } from "../gen/keywire/v1/roster_pb.ts";
import { syncRoster } from "../roster-sync/sync.ts";
import { connectionPair } from "../roster-sync/test-pair.ts";
import { parse } from "./envelope.ts";
import { Roster } from "./state.ts";

const network = h(vectors.network_id);
const now = vectors.now;
const root = h(vectors.keys[0]!.seed);
const other = h(vectors.keys[1]!.seed);
const vector = (name: string) => h(vectors.cases.find((c) => c.name === name)!.envelope);
const genesis = vector("valid-owner_add");
const owner = signed({
  kind: RecordKind.OWNER_ADD,
  subjectNoiseKey: h(vectors.keys[1]!.noise),
  subjectSigningKey: ed25519.getPublicKey(other),
  nodeId: new Uint8Array(16).fill(2),
  name: "Node B",
});

function signed(fields: MessageInitShape<typeof RecordPayloadSchema>, seed = root): Uint8Array {
  const payload = toBinary(
    RecordPayloadSchema,
    create(RecordPayloadSchema, {
      kind: RecordKind.NETWORK,
      seq: BigInt(now + 10),
      name: "Avery Chen",
      ...fields,
    }),
  );
  const message = concatBytes(
    new TextEncoder().encode("keywire roster v1\x00"),
    Uint8Array.of(1),
    network,
    payload,
  );
  return concatBytes(
    Uint8Array.of(1),
    ed25519.getPublicKey(seed),
    ed25519.sign(message, seed),
    payload,
  );
}

test("network records require only sequence and name and reject other fields and non-owners", () => {
  const roster = Roster.open(network, [genesis], now);
  for (const fields of [{ seq: 0n }, { name: "" }]) {
    expect(roster.apply([signed(fields)], now).results[0]!.code).toBe("field_missing");
  }
  for (const fields of [
    { subjectNoiseKey: new Uint8Array(32).fill(1) },
    { subjectSigningKey: ed25519.getPublicKey(other) },
    { expiresMs: BigInt(now + 100) },
    { endpoints: ["wss://node.test/ws"] },
    { nodeId: new Uint8Array(16).fill(1) },
    { relays: ["wss://relay.test/ws"] },
  ]) {
    expect(roster.apply([signed(fields)], now).results[0]!.code).toBe("field_forbidden");
  }
  for (const name of ["a".repeat(65), "李".repeat(22), "A\x00", "A\x85"]) {
    expect(roster.apply([signed({ name })], now).results[0]!.code).toBe("name");
  }
  expect(roster.apply([signed({}, other)], now).results[0]!.code).toBe("not_owner");
  expect(roster.networkName()).toBeUndefined();
  expect(roster.records()).toEqual([genesis]);
  const name = `${"李".repeat(20)}🌱`;
  expect(roster.apply([signed({ name })], now).changed).toBe(true);
  expect(roster.networkName()).toBe(name);
});

test("converges by sequence then signer key, retaining each owner's latest record", () => {
  const a = signed({ name: "Avery" });
  // The greater signer wins even when its record hash is lower: pick a name
  // whose record hashes below a.
  let n = 0;
  let b: Uint8Array;
  do b = signed({ name: `Morgan ${++n}` }, other);
  while (parse(a, network).id <= parse(b, network).id);
  const name = `Morgan ${n}`;
  for (const records of [
    [a, b, owner],
    [owner, b, a],
  ]) {
    const roster = Roster.open(network, [genesis, ...records], now);
    expect(roster.networkName()).toBe(name);
    expect(roster.records()).toHaveLength(4);
    roster.apply([signed({ name: "Later", seq: BigInt(now + 11) })], now);
    expect(roster.networkName()).toBe("Later");
    roster.apply([a, b], now);
    expect(roster.networkName()).toBe("Later");
    expect(roster.records()).toHaveLength(4);
    expect(Roster.open(network, roster.records().reverse(), now).networkName()).toBe("Later");
  }
});

test("removing an owner drops its network record and replays cannot restore it", () => {
  const a = signed({ name: "Avery" });
  const b = signed({ name: "Morgan", seq: BigInt(now + 20) }, other);
  for (const records of [[b], [a, b]]) {
    const roster = Roster.open(network, [genesis, owner, ...records], now);
    expect(roster.networkName()).toBe("Morgan");
    roster.apply([vector("valid-owner_remove")], now);
    expect(roster.networkName()).toBe(records.length === 1 ? undefined : "Avery");
    const retained = roster.records();
    roster.apply([b], now);
    expect(roster.records()).toEqual(retained);
    expect(Roster.open(network, retained.reverse(), now).networkName()).toBe(roster.networkName());
  }
});

test("roster sync carries names and owner removals and persists their projections", async () => {
  const [a, b] = await connectionPair();
  const source = Roster.open(
    network,
    [genesis, owner, signed({}), signed({ name: "Morgan", seq: BigInt(now + 20) }, other)],
    now,
  );
  const target = Roster.open(network, [genesis], now);
  const saved = vi.fn();
  const sa = syncRoster(a, source, () => {}, { now: () => now });
  const sb = syncRoster(b, target, saved, { now: () => now });
  try {
    await Promise.all([sa.sync(), sb.sync()]);
    expect(target.networkName()).toBe("Morgan");
    expect(target.records()).toEqual(source.records());
    source.apply([vector("valid-owner_remove")], now);
    await sa.sync();
    expect(target.networkName()).toBe("Avery Chen");
    expect(saved).toHaveBeenLastCalledWith(target.records());
  } finally {
    sa.close();
    sb.close();
    a.close();
    b.close();
  }
});

test("a name proof adds to a key's credentials what a fresh roster needs to name the Network", () => {
  const key = h(vectors.keys[0]!.noise);
  expect(Roster.open(network, [genesis, owner], now).nameProof(key, 4, now)).toEqual([]);
  const b = signed({ name: "Morgan" }, other);
  const roster = Roster.open(network, [genesis, owner, b], now);
  const credentials = roster.credentials(key, now);
  const proof = roster.nameProof(key, 4, now);
  expect(proof).toEqual([b, owner]);
  expect(Roster.open(network, [...credentials, ...proof], now).networkName()).toBe("Morgan");
  expect(roster.nameProof(key, 1, now)).toEqual([]);
  expect(roster.nameProof(new Uint8Array(32).fill(9), 4, now)).toEqual([]);
});
